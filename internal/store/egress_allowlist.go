// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// EgressAllowEntry is one internal destination a tenant admin approved.
type EgressAllowEntry struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Entry     string    `json:"entry"`
	Note      string    `json:"note"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// EgressAllowlist is the tenant's approved internal destinations, read and
// written only inside the tenant's own scope (row-level security).
type EgressAllowlist struct{}

const maxEgressAllowEntries = 64

// List returns the tenant's entries, oldest first.
func (EgressAllowlist) List(ctx context.Context, s tenancy.Scope) ([]EgressAllowEntry, error) {
	rows, err := s.Q.Query(ctx, `
		SELECT id::text, tenant_id::text, entry, note, created_by, created_at
		  FROM tenant_egress_allowlist
		 WHERE tenant_id = $1
		 ORDER BY created_at, entry`, s.Tenant.String())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (EgressAllowEntry, error) {
		var e EgressAllowEntry
		err := r.Scan(&e.ID, &e.TenantID, &e.Entry, &e.Note, &e.CreatedBy, &e.CreatedAt)
		return e, err
	})
}

// Destinations is the tenant's list parsed for the egress guard. An entry
// that no longer parses is skipped, so a stored row can only narrow, never
// widen, what the guard admits.
func (a EgressAllowlist) Destinations(ctx context.Context, s tenancy.Scope) (crypto.InternalDestinations, error) {
	entries, err := a.List(ctx, s)
	if err != nil {
		return nil, err
	}
	out := make(crypto.InternalDestinations, 0, len(entries))
	for _, e := range entries {
		if d, err := crypto.ParseInternalDestination(e.Entry); err == nil {
			out = append(out, d)
		}
	}
	return out, nil
}

// Add validates and stores one entry in its canonical form.
func (EgressAllowlist) Add(ctx context.Context, s tenancy.Scope, raw, note, createdBy string) (*EgressAllowEntry, error) {
	d, err := crypto.ParseInternalDestination(raw)
	if err != nil {
		return nil, apierror.Validation(err.Error())
	}
	if len(note) > 200 {
		return nil, apierror.Validation("note is at most 200 characters")
	}
	var count int
	if err := s.Q.QueryRow(ctx, `SELECT count(*) FROM tenant_egress_allowlist WHERE tenant_id = $1`, s.Tenant.String()).Scan(&count); err != nil {
		return nil, err
	}
	if count >= maxEgressAllowEntries {
		return nil, apierror.Validation(fmt.Sprintf("a tenant may approve at most %d internal destinations", maxEgressAllowEntries))
	}
	var e EgressAllowEntry
	err = s.Q.QueryRow(ctx, `
		INSERT INTO tenant_egress_allowlist (tenant_id, entry, note, created_by)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (tenant_id, entry) DO NOTHING
		RETURNING id::text, tenant_id::text, entry, note, created_by, created_at`,
		s.Tenant.String(), d.String(), note, createdBy).
		Scan(&e.ID, &e.TenantID, &e.Entry, &e.Note, &e.CreatedBy, &e.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, apierror.Conflict(fmt.Sprintf("%s is already approved", d.String()))
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// Remove deletes one entry and returns what it approved.
func (EgressAllowlist) Remove(ctx context.Context, s tenancy.Scope, id string) (string, error) {
	var entry string
	err := s.Q.QueryRow(ctx, `
		DELETE FROM tenant_egress_allowlist
		 WHERE tenant_id = $1 AND id::text = $2
		RETURNING entry`, s.Tenant.String(), id).Scan(&entry)
	if err != nil {
		return "", notFound("internal destination", err)
	}
	return entry, nil
}
