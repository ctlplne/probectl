// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/apierror"
)

// Domain models. UUIDs are carried as canonical strings so they map cleanly onto
// OTel resource attributes (S6/S22) and across the API (S9).

// Tenant is the outermost entity and security boundary (F50).
type Tenant struct {
	ID        string    `json:"id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Organization is the top of the in-tenant hierarchy (Tenant → Org → Team → Project).
type Organization struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Team belongs to an organization.
type Team struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	OrgID     string    `json:"org_id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Project belongs to a team.
type Project struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	TeamID    string    `json:"team_id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// User is a tenant member (per-tenant identity; SSO in S18, SCIM lifecycle in
// S31). ExternalID/UserName are the SCIM identifiers (the IdP's id + userName);
// Attributes are the ABAC subject attributes (e.g. department).
type User struct {
	ID          string            `json:"id"`
	TenantID    string            `json:"tenant_id"`
	Email       string            `json:"email"`
	DisplayName string            `json:"display_name"`
	Status      string            `json:"status"`
	ExternalID  string            `json:"external_id,omitempty"`
	UserName    string            `json:"user_name,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"`
	// OIDCIssuer/OIDCSubject are the ID token's stable (iss, sub) binding
	// (AUTHZ-03). Empty until a first OIDC login records them; thereafter only
	// that exact pair logs into this account, and a second subject presenting
	// the same email is refused. Never JSON-serialized (internal binding only).
	OIDCIssuer  string    `json:"-"`
	OIDCSubject string    `json:"-"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// ScimToken is a per-tenant SCIM bearer-token record (metadata only; the token
// hash is never returned).
type ScimToken struct {
	ID         string     `json:"id"`
	TenantID   string     `json:"tenant_id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	// Roles are the role slugs the token may manage; absent means every role.
	Roles []string `json:"roles,omitempty"`
}

// TenantIDP is one tenant's OIDC relying-party configuration. ClientSecret is
// populated only on the pre-login resolver path and is never JSON-serialized.
// ClientSecretConfigured lets admin surfaces report presence without exposing
// either plaintext or ciphertext.
type TenantIDP struct {
	TenantID               string          `json:"tenant_id"`
	Issuer                 string          `json:"issuer"`
	ClientID               string          `json:"client_id"`
	ClientSecret           string          `json:"-"`
	ClientSecretConfigured bool            `json:"client_secret_configured"`
	RedirectURL            string          `json:"redirect_url"`
	Scopes                 []string        `json:"scopes"`
	Enabled                bool            `json:"enabled"`
	Flags                  map[string]bool `json:"flags"`
	CreatedAt              time.Time       `json:"created_at"`
	UpdatedAt              time.Time       `json:"updated_at"`
}

// TenantIDPInput is the admin mutation shape. An empty ClientSecret preserves
// an existing secret; creating a tenant override requires a non-empty secret.
type TenantIDPInput struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
	Enabled      bool
	Flags        map[string]bool
}

// Role is a tenant-scoped RBAC role (enforcement lands in S18).
type Role struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	IsSystem    bool      `json:"is_system"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// ProviderOperator is a provider/MSP operator — NOT a tenant user (F51).
type ProviderOperator struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// BreakGlassGrant is a time-bounded, consented, audited grant for an operator to
// access one tenant's data (F51).
type BreakGlassGrant struct {
	ID         string     `json:"id"`
	OperatorID string     `json:"operator_id"`
	TenantID   string     `json:"tenant_id"`
	Reason     string     `json:"reason"`
	Scope      string     `json:"scope"`
	GrantedBy  string     `json:"granted_by"`
	GrantedAt  time.Time  `json:"granted_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	RevokedBy  *string    `json:"revoked_by,omitempty"`
}

// notFound maps a pgx no-rows error to a domain NotFound; other errors pass
// through unchanged.
func notFound(entity string, err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return apierror.NotFound(entity + " not found")
	}
	return err
}
