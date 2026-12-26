// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const (
	incidentMessagesEvery   = 15 * time.Second
	incidentMessagesAtOnce  = 8  // tenants, so that one slow receiver holds up nobody else
	incidentMessagesPerLook = 20 // for one tenant, so that a storm of incidents is spread out
	incidentMessageTimeout  = 15 * time.Second
)

// IncidentMessenger tells each tenant's notification channels about the tenant's incidents:
// once when one begins, again when it gets worse, when all has been well for two minutes, and when it comes back after
// that. What it still has to say is in the database, so a restart loses nothing and another replica can take over.
type IncidentMessenger struct {
	pool     *pgxpool.Pool
	notifier *alert.Notifier
	log      *slog.Logger
	now      func() time.Time
}

// NewIncidentMessenger builds a messenger that sends the way alert rules do.
func NewIncidentMessenger(pool *pgxpool.Pool, deps alert.ChannelDeps, log *slog.Logger) *IncidentMessenger {
	return &IncidentMessenger{pool: pool, notifier: alert.NewNotifier(deps, log), log: log, now: time.Now}
}

// Run looks for something to say until ctx ends. One replica does this at a time.
func (m *IncidentMessenger) Run(ctx context.Context) error {
	ticker := time.NewTicker(incidentMessagesEvery)
	defer ticker.Stop()
	for {
		if err := m.look(ctx); err != nil && ctx.Err() == nil {
			m.log.Warn("incident messages: some tenants could not be served", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (m *IncidentMessenger) look(ctx context.Context) error {
	tenants, err := store.NewTenants(m.pool).List(ctx)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	var failed error
	var wg sync.WaitGroup
	room := make(chan struct{}, incidentMessagesAtOnce)
	for _, tenant := range tenants {
		if tenant.Status != "active" {
			continue
		}
		room <- struct{}{}
		wg.Go(func() {
			defer func() { <-room }()
			if err := m.serve(ctx, tenancy.ID(tenant.ID)); err != nil {
				mu.Lock()
				failed = errors.Join(failed, fmt.Errorf("tenant %s: %w", tenant.ID, err))
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return failed
}

// serve sends what one tenant's channels are waiting for. No transaction is open while a
// receiver takes its time.
func (m *IncidentMessenger) serve(ctx context.Context, tenant tenancy.ID) error {
	ctx = tenancy.WithTenant(ctx, tenant)
	var due []store.IncidentMessage
	channels := map[string]store.NotificationChannel{}
	if err := tenancy.InTenant(ctx, m.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		if due, err = (store.IncidentMessages{}).Due(ctx, sc, m.now(), incidentMessagesPerLook); err != nil || len(due) == 0 {
			return err
		}
		found, err := (store.NotificationChannels{}).List(ctx, sc)
		for _, c := range found {
			channels[c.ID] = c
		}
		return err
	}); err != nil {
		return err
	}
	var failed error
	for _, message := range due {
		channel, known := channels[message.ChannelID]
		if !known {
			continue // or it did not answer a moment ago, and the others need not wait for it once more
		}
		problem := alert.DeliveryProblem(m.send(ctx, tenant, channel, message))
		if err := tenancy.InTenant(ctx, m.pool, func(ctx context.Context, sc tenancy.Scope) error {
			if err := (store.IncidentMessages{}).Told(ctx, sc, message, problem == "", m.now()); err != nil {
				return err
			}
			return (store.NotificationChannels{}).Delivered(ctx, sc, channel.ID, problem)
		}); err != nil {
			failed = errors.Join(failed, err)
		}
		if problem != "" {
			delete(channels, channel.ID)
			m.log.Warn("incident message did not arrive", "tenant_id", tenant.String(), "incident_id", message.IncidentID,
				"channel", channel.Name, "type", channel.Spec.Type, "problem", problem)
		}
	}
	return failed
}

func (m *IncidentMessenger) send(ctx context.Context, tenant tenancy.ID, channel store.NotificationChannel, message store.IncidentMessage) error {
	ctx, cancel := context.WithTimeout(ctx, incidentMessageTimeout)
	defer cancel()
	news := &alert.IncidentNews{Began: message.Began, BeganAs: message.BeganAs, Told: alert.Severity(message.Told), Again: message.Again}
	state, at := alert.StateFiring, message.Began
	if message.Again {
		news.Told = "" // a pager has nothing left to end
	}
	if message.Ended {
		past := inThePast.Replace(message.Summary)
		if past == message.Summary { // it says how it was while it lasted, and has no other tense
			past = ""
		}
		state, message.Summary = alert.StateResolved, past
		at, news.Over = *message.Over, *message.Over
	}
	return m.notifier.Send(ctx, tenant.String(), channel.Spec, alert.Alert{RuleID: "incident-" + message.IncidentID, RuleName: message.Title,
		TenantID: tenant.String(), State: state, Severity: alert.Severity(message.Severity), Reason: message.Summary, At: at.UTC(), Incident: news})
}
