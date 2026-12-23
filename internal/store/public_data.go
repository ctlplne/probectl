// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/publicdata"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// PublicData keeps which shared public data sources were turned on in the console. The
// choice belongs to the whole server, as the data does: neither carries a tenant.
type PublicData struct{ pool *pgxpool.Pool }

// NewPublicData returns the store of public data choices.
func NewPublicData(pool *pgxpool.Pool) *PublicData { return &PublicData{pool: pool} }

// List returns every choice that was made.
func (p *PublicData) List(ctx context.Context) ([]publicdata.Choice, error) {
	rows, err := p.pool.Query(ctx, `SELECT source,enabled,changed_by,changed_at FROM public.public_data_sources ORDER BY source`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (publicdata.Choice, error) {
		var c publicdata.Choice
		err := row.Scan(&c.Source, &c.On, &c.By, &c.Changed)
		return c, err
	})
}

// Set records a choice inside the caller's transaction, which also holds its audit record.
func (p *PublicData) Set(ctx context.Context, sc tenancy.Scope, source publicdata.Source, on bool, by string) error {
	_, err := sc.Q.Exec(ctx, `INSERT INTO public.public_data_sources(source,enabled,changed_by) VALUES ($1,$2,$3)
 ON CONFLICT (source) DO UPDATE SET enabled=EXCLUDED.enabled,changed_by=EXCLUDED.changed_by,changed_at=now()`, string(source), on, by)
	return err
}

// OneTenant reports whether this server hosts a single tenant. Only then may that tenant's
// administrator decide for the whole server.
func (p *PublicData) OneTenant(ctx context.Context) (bool, error) {
	var one bool
	err := tenancy.InProvider(ctx, p.pool, func(ctx context.Context, q tenancy.Querier) error {
		return q.QueryRow(ctx, `SELECT count(*)=1 FROM (SELECT 1 FROM public.tenants WHERE status<>'deleted' LIMIT 2) hosted`).Scan(&one)
	})
	return one, err
}
