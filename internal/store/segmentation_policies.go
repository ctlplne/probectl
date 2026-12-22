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
	"github.com/ctlplne/probectl/internal/compliance"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// SegmentationPolicy is one policy that a tenant declared. Revision counts its
// edits, so a stale edit is refused.
type SegmentationPolicy struct {
	Name      string            `json:"name"`
	Policy    compliance.Policy `json:"policy"`
	Revision  int               `json:"revision"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// SegmentationPolicies reads and writes a tenant's own segmentation policies.
// Every call runs in the caller's tenant scope: row-level security and the
// tenant_id predicate both bound it.
type SegmentationPolicies struct{}

// MaxTenantSegmentationPolicies caps a tenant's own policies: every flow is
// checked against each.
const MaxTenantSegmentationPolicies = 50

const segmentationPolicyCols = `name, policy, revision, created_at, updated_at`

func scanSegmentationPolicy(row pgx.Row) (*SegmentationPolicy, error) {
	var p SegmentationPolicy
	if err := row.Scan(&p.Name, &p.Policy, &p.Revision, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, err
	}
	return &p, nil
}

// List returns the tenant's own policies, by name.
func (SegmentationPolicies) List(ctx context.Context, s tenancy.Scope) ([]SegmentationPolicy, error) {
	rows, err := s.Q.Query(ctx, `SELECT `+segmentationPolicyCols+` FROM segmentation_policies WHERE tenant_id = $1 ORDER BY name LIMIT $2`,
		s.Tenant.String(), MaxTenantSegmentationPolicies)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SegmentationPolicy{}
	for rows.Next() {
		p, err := scanSegmentationPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// Get returns one policy.
func (SegmentationPolicies) Get(ctx context.Context, s tenancy.Scope, name string) (*SegmentationPolicy, error) {
	p, err := scanSegmentationPolicy(s.Q.QueryRow(ctx,
		`SELECT `+segmentationPolicyCols+` FROM segmentation_policies WHERE tenant_id = $1 AND name = $2`, s.Tenant.String(), name))
	return p, notFound("segmentation policy", err)
}

// Create stores a new policy. A name the tenant already uses is a conflict, and a
// tenant at MaxTenantSegmentationPolicies is refused.
func (SegmentationPolicies) Create(ctx context.Context, s tenancy.Scope, policy compliance.Policy) (*SegmentationPolicy, error) {
	var count int
	if err := s.Q.QueryRow(ctx, `SELECT count(*) FROM segmentation_policies WHERE tenant_id = $1`, s.Tenant.String()).Scan(&count); err != nil {
		return nil, err
	}
	if count >= MaxTenantSegmentationPolicies {
		return nil, apierror.Validation("a tenant can declare at most 50 segmentation policies; delete one first")
	}
	p, err := scanSegmentationPolicy(s.Q.QueryRow(ctx,
		`INSERT INTO segmentation_policies (tenant_id, name, policy) VALUES ($1, $2, $3) RETURNING `+segmentationPolicyCols,
		s.Tenant.String(), policy.Name, policy))
	if err != nil {
		return nil, mapWriteErr("segmentation policy", err)
	}
	return p, nil
}

// Update replaces a policy when the caller read its current revision, so two edits
// never silently overwrite each other.
func (SegmentationPolicies) Update(ctx context.Context, s tenancy.Scope, policy compliance.Policy, revision int) (*SegmentationPolicy, error) {
	p, err := scanSegmentationPolicy(s.Q.QueryRow(ctx,
		`UPDATE segmentation_policies SET policy = $3, revision = revision + 1, updated_at = now()
		  WHERE tenant_id = $1 AND name = $2 AND revision = $4 RETURNING `+segmentationPolicyCols,
		s.Tenant.String(), policy.Name, policy, revision))
	if errors.Is(err, pgx.ErrNoRows) {
		if _, getErr := (SegmentationPolicies{}).Get(ctx, s, policy.Name); getErr != nil {
			return nil, getErr
		}
		return nil, apierror.Conflict("the segmentation policy changed since it was read; read it again")
	}
	return p, err
}

// Delete removes a policy.
func (SegmentationPolicies) Delete(ctx context.Context, s tenancy.Scope, name string) error {
	tag, err := s.Q.Exec(ctx, `DELETE FROM segmentation_policies WHERE tenant_id = $1 AND name = $2`, s.Tenant.String(), name)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return apierror.NotFound("segmentation policy not found")
	}
	return nil
}
