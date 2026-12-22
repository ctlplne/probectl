// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// ScimTokens persists SCIM bearer tokens (S31, F25). The IdP presents one to
// /scim/v2; like sessions, the auth lookup is PRE-TENANT — the token selects its
// own tenant — and only the hash is stored, so a database read cannot mint a
// token. A SCIM token authenticates the directory service to a TENANT (not a
// user): SCIM acts as the provisioning system, not a person. Normal admin
// reads/writes run inside tenant-scoped RLS transactions; the pre-tenant
// Authenticate path is the only narrow table lookup before the tenant is known.
type ScimTokens struct{ pool *pgxpool.Pool }

// NewScimTokens binds the repository to the pool (the pre-tenant auth path).
func NewScimTokens(pool *pgxpool.Pool) ScimTokens { return ScimTokens{pool: pool} }

// MaxScimTokenRoles bounds the list of roles one token names.
const MaxScimTokenRoles = 100

// ErrInvalidScimToken is returned when a token hash does not resolve to a live token.
var ErrInvalidScimToken = errors.New("store: invalid or revoked scim token")

// Create stores a new SCIM token (by hash) for a tenant and returns its id.
func (s ScimTokens) Create(ctx context.Context, tenantID, name string, tokenHash []byte) (string, error) {
	var id string
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var createErr error
		id, createErr = s.CreateScoped(ctx, sc, name, tokenHash)
		return createErr
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// CreateScoped stores a token inside the caller's tenant transaction. Use this
// from mutation handlers that must commit the token row and audit row together.
func (s ScimTokens) CreateScoped(ctx context.Context, sc tenancy.Scope, name string, tokenHash []byte) (string, error) {
	return s.CreateScopedWithExpiry(ctx, sc, name, tokenHash, nil)
}

// CreateScopedWithExpiry stores an optional expiry in the same tenant-RLS
// transaction as the credential locator and the caller's audit append.
func (s ScimTokens) CreateScopedWithExpiry(ctx context.Context, sc tenancy.Scope, name string, tokenHash []byte, expiresAt *time.Time) (string, error) {
	return s.CreateLimitedScoped(ctx, sc, name, tokenHash, expiresAt, nil)
}

// CreateLimitedScoped is CreateScopedWithExpiry for a token that may manage
// only the named roles. Nil means every role; each name must be a role of the
// tenant.
func (s ScimTokens) CreateLimitedScoped(ctx context.Context, sc tenancy.Scope, name string, tokenHash []byte, expiresAt *time.Time, roles []string) (string, error) {
	if roles != nil {
		var unknown []string
		if err := sc.Q.QueryRow(ctx, `SELECT coalesce(array_agg(want), '{}') FROM unnest($1::text[]) want
			WHERE NOT EXISTS (SELECT 1 FROM roles WHERE tenant_id = $2 AND slug = want)`, roles, sc.Tenant.String()).Scan(&unknown); err != nil {
			return "", err
		}
		if len(unknown) > 0 {
			return "", apierror.Validation("there is no role " + strings.Join(unknown, ", "))
		}
	}
	var id string
	if err := sc.Q.QueryRow(ctx,
		`INSERT INTO scim_tokens (tenant_id, name, token_hash, expires_at, roles) VALUES ($1, $2, $3, $4, $5) RETURNING id::text`,
		sc.Tenant.String(), name, tokenHash, expiresAt, roles).Scan(&id); err != nil {
		return "", mapWriteErr("scim_token", err)
	}
	if err := registerCredential(ctx, sc, credentialSCIM, id, tokenHash); err != nil {
		return "", err
	}
	return id, nil
}

// Authenticate resolves a token hash to its tenant and the roles the token may
// manage (nil means every role), rejecting revoked tokens, and stamps
// last_used_at. Pre-tenant: the token is the tenant selector.
func (s ScimTokens) Authenticate(ctx context.Context, tokenHash []byte) (tenantID string, roles []string, err error) {
	tenantID, err = resolveCredential(ctx, s.pool, credentialSCIM, tokenHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, ErrInvalidScimToken
	}
	if err != nil {
		return "", nil, err
	}
	err = tenancy.InTenant(
		tenancy.WithTenant(ctx, tenancy.ID(tenantID)),
		s.pool,
		func(ctx context.Context, sc tenancy.Scope) error {
			// DPR-096: verify by reading; the last-used stamp is best-effort.
			// AUTHZ-08: an expired token is rejected exactly like a revoked one
			// (→ pgx.ErrNoRows → ErrInvalidScimToken → 401). NULL expires_at is
			// non-expiring. The pre-tenant resolveCredential step routes by hash
			// only, so this scoped read is the enforcement point.
			if err := sc.Q.QueryRow(ctx,
				`SELECT roles FROM scim_tokens
				  WHERE token_hash = $1
				    AND tenant_id = $2
				    AND revoked_at IS NULL
				    AND (expires_at IS NULL OR expires_at > now())`,
				tokenHash, tenantID,
			).Scan(&roles); err != nil {
				return err
			}
			touchCredential(ctx, sc.Q,
				`UPDATE scim_tokens SET last_used_at = now()
				  WHERE token_hash = $1 AND tenant_id = $2 AND revoked_at IS NULL`,
				tokenHash, tenantID)
			return nil
		},
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, ErrInvalidScimToken
	}
	return tenantID, roles, err
}

// list returns a tenant's SCIM tokens (metadata only — never the hash).
func (s ScimTokens) list(ctx context.Context, tenantID string) ([]ScimToken, error) {
	var out []ScimToken
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var listErr error
		out, listErr = s.ListScoped(ctx, sc)
		return listErr
	})
	return out, err
}

// ListScoped returns token metadata through the caller's tenant-scoped RLS
// transaction. The query intentionally has no tenant predicate: storage-layer
// isolation, not handler filtering, is the outer boundary.
func (s ScimTokens) ListScoped(ctx context.Context, sc tenancy.Scope) ([]ScimToken, error) {
	rows, err := sc.Q.Query(ctx,
		`SELECT id::text, tenant_id::text, name, created_at, last_used_at, revoked_at, expires_at, roles
		 FROM scim_tokens ORDER BY created_at DESC LIMIT 500`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScimToken{}
	for rows.Next() {
		var t ScimToken
		if err := rows.Scan(&t.ID, &t.TenantID, &t.Name, &t.CreatedAt, &t.LastUsedAt, &t.RevokedAt, &t.ExpiresAt, &t.Roles); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CreatedScoped reports whether the tenant has ever created a SCIM token. This
// is a checklist/progress bit, not a secret-bearing token read.
func (s ScimTokens) CreatedScoped(ctx context.Context, sc tenancy.Scope) (bool, error) {
	var ok bool
	err := sc.Q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM scim_tokens)`).Scan(&ok)
	return ok, err
}

// Revoke marks a tenant's SCIM token revoked.
func (s ScimTokens) Revoke(ctx context.Context, tenantID, id string) error {
	return tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		return s.RevokeScoped(ctx, sc, id)
	})
}

// RevokeScoped marks a tenant's SCIM token revoked inside the caller's tenant
// transaction. Use this when the revocation and audit row must be atomic.
func (s ScimTokens) RevokeScoped(ctx context.Context, sc tenancy.Scope, id string) error {
	var tokenHash []byte
	err := sc.Q.QueryRow(ctx,
		`UPDATE scim_tokens SET revoked_at = now()
		 WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL
		 RETURNING token_hash`,
		sc.Tenant.String(), id,
	).Scan(&tokenHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidScimToken
	}
	if err != nil {
		return err
	}
	if err := revokeCredential(ctx, sc, credentialSCIM, tokenHash); err != nil {
		return invalidCredential(err, ErrInvalidScimToken)
	}
	return nil
}
