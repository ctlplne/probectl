// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/siem"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// ProviderSIEMPoller sends the provider's own audit stream, break-glass
// included, to a SIEM that only the provider reads. It has its own destination,
// token and cursor and never touches a tenant's stream; a tenant's export never
// carries a provider event (docs/guardrails.md G7-7).
type ProviderSIEMPoller struct {
	pool     *pgxpool.Pool
	fw       *siem.Forwarder
	redact   map[string]struct{}
	interval time.Duration
	post     time.Duration
	log      *slog.Logger
	pending  atomic.Int64
}

// BuildProviderSIEM returns the poller, or nil when no destination is set. The
// destination is validated when the configuration loads.
func BuildProviderSIEM(cfg *config.Config, pool *pgxpool.Pool, log *slog.Logger) (*ProviderSIEMPoller, error) {
	if cfg == nil || cfg.SIEMProviderEndpoint == "" {
		return nil, nil
	}
	fw, err := siemForwarder(cfg.SIEMProviderPreset, "", cfg.SIEMProviderEndpoint, cfg.SIEMProviderToken, "", cfg.SIEMProviderCAFile, log)
	if err != nil {
		return nil, err
	}
	return &ProviderSIEMPoller{pool: pool, fw: fw, redact: redactionSet(cfg.SIEMRedactKeys),
		interval: max(cfg.SIEMPollInterval, time.Second), post: siemPostTimeout, log: log}, nil
}

// RegisterMetrics publishes how far the export is behind.
func (p *ProviderSIEMPoller) RegisterMetrics(m *metrics.Registry) {
	if m != nil {
		m.Gauge("probectl_siem_provider_backlog_events", "Provider audit events not yet accepted by the provider's own SIEM.",
			func() float64 { return float64(p.pending.Load()) })
	}
}

// Run polls until ctx is canceled.
func (p *ProviderSIEMPoller) Run(ctx context.Context) error {
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		if err := p.drain(ctx); err != nil && ctx.Err() == nil {
			p.log.Warn("siem: the provider audit export pauses until the next round", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (p *ProviderSIEMPoller) drain(ctx context.Context) error {
	for {
		if more, err := p.page(ctx); err != nil || !more {
			return err
		}
	}
}

func (p *ProviderSIEMPoller) page(ctx context.Context) (more bool, err error) {
	var from, pruned, head int64
	if err := tenancy.InProvider(ctx, p.pool, func(ctx context.Context, q tenancy.Querier) (err error) {
		if from, err = store.ProviderSIEMCursor(ctx, q); err != nil {
			return err
		}
		err = q.QueryRow(ctx, `SELECT pruned_seq, head_seq FROM provider_audit_stream_head WHERE singleton`).Scan(&pruned, &head)
		if errors.Is(err, pgx.ErrNoRows) {
			err = nil
		}
		return err
	}); err != nil {
		return false, err
	}
	if from < pruned {
		p.log.Warn("siem: older provider audit events were pruned before they could be exported; the signed WORM copy holds them",
			"from_seq", from+1, "to_seq", pruned)
		from = pruned
	}
	p.pending.Store(head - from)
	events, err := audit.ListProvider(ctx, p.pool, from, audit.DefaultExportPageSize)
	if err != nil || len(events) == 0 {
		return false, err
	}
	batch := make([]siem.Event, 0, len(events))
	for _, ev := range events {
		out := auditToSIEM("", ev, p.redact, true)
		out.Attributes["audit.stream"] = "provider"
		batch = append(batch, out)
	}
	// No transaction is open while the SIEM answers.
	postCtx, cancel := context.WithTimeout(ctx, p.post)
	defer cancel()
	if err := p.fw.DeliverBatch(postCtx, batch); err != nil {
		return false, err
	}
	last := events[len(events)-1].Seq
	if err := tenancy.InProvider(ctx, p.pool, func(ctx context.Context, q tenancy.Querier) error {
		return store.AdvanceProviderSIEMCursor(ctx, q, last)
	}); err != nil {
		return false, err
	}
	p.pending.Store(max(head-last, 0))
	return len(events) == audit.DefaultExportPageSize, nil
}
