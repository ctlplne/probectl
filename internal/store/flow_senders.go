// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// FlowSender is one router whose flow the tenant's collectors take.
type FlowSender struct {
	Address   string    `json:"address"`
	Name      string    `json:"name"`
	Site      string    `json:"site,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// FlowSenders keeps the tenant's list; every statement filters on the scope's
// tenant as well as running under FORCE RLS (docs/guardrails.md G7-1).
type FlowSenders struct{}

const flowSenderColumns = `host(address), name, site, created_at, updated_at`

func scanFlowSender(row pgx.CollectableRow) (FlowSender, error) {
	var f FlowSender
	err := row.Scan(&f.Address, &f.Name, &f.Site, &f.CreatedAt, &f.UpdatedAt)
	return f, err
}

// List returns the tenant's routers by name.
func (FlowSenders) List(ctx context.Context, s tenancy.Scope) ([]FlowSender, error) {
	rows, err := s.Q.Query(ctx, `SELECT `+flowSenderColumns+` FROM flow_senders
		 WHERE tenant_id = $1 ORDER BY name, address`, s.Tenant.String())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanFlowSender)
}

// Save adds a router, or renames the one with this address.
func (FlowSenders) Save(ctx context.Context, s tenancy.Scope, address netip.Addr, name, site string) (FlowSender, error) {
	// One at a time for a tenant, so that two people cannot pass the limit together.
	if _, err := s.Q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('flow_senders:' || $1, 0))`, s.Tenant.String()); err != nil {
		return FlowSender{}, err
	}
	var others int
	if err := s.Q.QueryRow(ctx, `SELECT count(*) FROM flow_senders WHERE tenant_id = $1 AND address <> $2`,
		s.Tenant.String(), address).Scan(&others); err != nil {
		return FlowSender{}, err
	}
	if others >= flow.MaxConsoleSenders {
		return FlowSender{}, apierror.Validation("this tenant already has 1000 routers; remove one first, or name a range in the collector's own file")
	}
	rows, err := s.Q.Query(ctx, `INSERT INTO flow_senders (tenant_id, address, name, site) VALUES ($1, $2, $3, $4)
		 ON CONFLICT (tenant_id, address) DO UPDATE SET name = EXCLUDED.name, site = EXCLUDED.site, updated_at = now()
		 RETURNING `+flowSenderColumns, s.Tenant.String(), address, name, site)
	if err != nil {
		return FlowSender{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanFlowSender)
}

// Delete takes a router off the list.
func (FlowSenders) Delete(ctx context.Context, s tenancy.Scope, address netip.Addr) (FlowSender, error) {
	rows, err := s.Q.Query(ctx, `DELETE FROM flow_senders WHERE tenant_id = $1 AND address = $2 RETURNING `+flowSenderColumns,
		s.Tenant.String(), address)
	if err != nil {
		return FlowSender{}, err
	}
	f, err := pgx.CollectExactlyOneRow(rows, scanFlowSender)
	return f, notFound("router", err)
}

// Collector is one registered bus collector and what it last said about itself.
type Collector struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Hostname   string          `json:"hostname"`
	LastSeenAt *time.Time      `json:"last_seen_at,omitempty"`
	Report     json.RawMessage `json:"-"`
}

// Collectors reads and updates the tenant's registered bus collectors.
type Collectors struct{}

// List returns the tenant's collectors of one plane.
func (Collectors) List(ctx context.Context, s tenancy.Scope, plane string) ([]Collector, error) {
	rows, err := s.Q.Query(ctx, `
		SELECT id::text, name, hostname, last_seen_at, collector_report FROM agents
		 WHERE tenant_id = $1 AND collector_plane = $2
		 ORDER BY name, id LIMIT 500`, s.Tenant.String(), plane)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Collector, error) {
		var c Collector
		err := r.Scan(&c.ID, &c.Name, &c.Hostname, &c.LastSeenAt, &c.Report)
		return c, err
	})
}

// Seen records that a collector asked for work, and what it said about itself:
// asking proves that it runs and reaches the control plane, so a collector that
// has nothing to do yet shows online in the fleet. It returns what the collector
// had said before. For an id that is no collector of this plane and tenant it
// reports false and changes nothing.
func (Collectors) Seen(ctx context.Context, s tenancy.Scope, plane, id string, report any) (before json.RawMessage, found bool, err error) {
	raw, err := json.Marshal(report)
	if err != nil {
		return nil, false, err
	}
	err = s.Q.QueryRow(ctx, `
		WITH known AS (
			SELECT id, collector_report FROM agents
			 WHERE tenant_id = $1 AND id::text = $2 AND collector_plane = $3 FOR UPDATE
		)
		UPDATE agents a SET status = 'online', last_seen_at = now(), collector_report = $4::jsonb
		  FROM known WHERE a.tenant_id = $1 AND a.id = known.id
		RETURNING known.collector_report`,
		s.Tenant.String(), id, plane, string(raw)).Scan(&before)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	return before, err == nil, err
}
