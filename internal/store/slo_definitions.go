// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// SLODefinition is one tenant-authored OpenSLO v1 definition (FX-48, F42).
// Document is the canonical YAML the control plane validated and bound to
// the tenant; Revision counts its edits so a stale edit is refused.
type SLODefinition struct {
	Name      string    `json:"name"`
	Document  string    `json:"document"`
	Revision  int       `json:"revision"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SLODefinitions reads and writes a tenant's authored SLOs. Every call runs in
// the caller's tenant scope: RLS and the tenant_id predicate both bound it.
type SLODefinitions struct{}

// MaxTenantSLODefinitions caps a tenant's authored SLOs.
const MaxTenantSLODefinitions = 200

const sloDefinitionCols = `name, document, revision, created_at, updated_at`

func scanSLODefinition(row pgx.Row) (*SLODefinition, error) {
	var d SLODefinition
	if err := row.Scan(&d.Name, &d.Document, &d.Revision, &d.CreatedAt, &d.UpdatedAt); err != nil {
		return nil, err
	}
	return &d, nil
}

// List returns the tenant's authored definitions, by name.
func (SLODefinitions) List(ctx context.Context, s tenancy.Scope) ([]SLODefinition, error) {
	rows, err := s.Q.Query(ctx, `SELECT `+sloDefinitionCols+` FROM slo_definitions WHERE tenant_id = $1 ORDER BY name LIMIT $2`,
		s.Tenant.String(), MaxTenantSLODefinitions)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SLODefinition
	for rows.Next() {
		d, err := scanSLODefinition(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

// Get returns one authored definition.
func (SLODefinitions) Get(ctx context.Context, s tenancy.Scope, name string) (*SLODefinition, error) {
	d, err := scanSLODefinition(s.Q.QueryRow(ctx,
		`SELECT `+sloDefinitionCols+` FROM slo_definitions WHERE tenant_id = $1 AND name = $2`, s.Tenant.String(), name))
	return d, notFound("SLO definition", err)
}

// Create stores a new definition; a name the tenant already uses is a
// conflict, and a tenant at MaxTenantSLODefinitions is refused.
func (SLODefinitions) Create(ctx context.Context, s tenancy.Scope, name, document string) (*SLODefinition, error) {
	var count int
	if err := s.Q.QueryRow(ctx, `SELECT count(*) FROM slo_definitions WHERE tenant_id = $1`, s.Tenant.String()).Scan(&count); err != nil {
		return nil, err
	}
	if count >= MaxTenantSLODefinitions {
		return nil, apierror.Validation("a tenant can author at most 200 SLOs; delete one first")
	}
	d, err := scanSLODefinition(s.Q.QueryRow(ctx,
		`INSERT INTO slo_definitions (tenant_id, name, document) VALUES ($1, $2, $3) RETURNING `+sloDefinitionCols,
		s.Tenant.String(), name, document))
	if err != nil {
		return nil, mapWriteErr("SLO definition", err)
	}
	return d, nil
}

// Update replaces a definition's document when the caller read the current
// revision; an older revision is a conflict, so two edits never silently
// overwrite each other.
func (SLODefinitions) Update(ctx context.Context, s tenancy.Scope, name, document string, revision int) (*SLODefinition, error) {
	d, err := scanSLODefinition(s.Q.QueryRow(ctx,
		`UPDATE slo_definitions SET document = $3, revision = revision + 1, updated_at = now()
		  WHERE tenant_id = $1 AND name = $2 AND revision = $4 RETURNING `+sloDefinitionCols,
		s.Tenant.String(), name, document, revision))
	if errors.Is(err, pgx.ErrNoRows) {
		if _, getErr := (SLODefinitions{}).Get(ctx, s, name); getErr != nil {
			return nil, getErr
		}
		return nil, apierror.Conflict("the SLO definition changed since it was read; read it again")
	}
	return d, err
}

// Delete removes a definition.
func (SLODefinitions) Delete(ctx context.Context, s tenancy.Scope, name string) error {
	tag, err := s.Q.Exec(ctx, `DELETE FROM slo_definitions WHERE tenant_id = $1 AND name = $2`, s.Tenant.String(), name)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return apierror.NotFound("SLO definition not found")
	}
	return nil
}
