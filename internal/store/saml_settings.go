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

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// TenantSAML is a tenant's SAML 2.0 identity provider (blind test G2). The
// metadata is public: it names the IdP and carries its signing certificates.
type TenantSAML struct {
	TenantID       string `json:"tenant_id"`
	IDPMetadataXML string `json:"idp_metadata_xml"`
	IDPEntityID    string `json:"idp_entity_id"`
	EmailAttribute string `json:"email_attribute"`
	NameAttribute  string `json:"name_attribute"`
	Enabled        bool   `json:"enabled"`
	// BaseURL is the address people sign in at, when the tenant's admin gave one.
	BaseURL   string    `json:"base_url"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TenantSAMLInput is the writable part, validated by the API first.
type TenantSAMLInput struct {
	IDPMetadataXML string
	IDPEntityID    string
	EmailAttribute string
	NameAttribute  string
	Enabled        bool
	BaseURL        string
}

// TenantSAMLs stores one SAML IdP per tenant; every statement filters on the
// scope's tenant as well as running under FORCE RLS (docs/guardrails.md G7-1).
type TenantSAMLs struct{}

// Get returns the tenant's SAML IdP, or a not-found error.
func (TenantSAMLs) Get(ctx context.Context, s tenancy.Scope) (*TenantSAML, error) {
	var t TenantSAML
	err := s.Q.QueryRow(ctx, `
		SELECT tenant_id::text, idp_metadata_xml, idp_entity_id, email_attribute,
		       name_attribute, enabled, base_url, updated_at
		  FROM tenant_saml_settings
		 WHERE tenant_id = $1`, s.Tenant.String()).Scan(&t.TenantID, &t.IDPMetadataXML, &t.IDPEntityID,
		&t.EmailAttribute, &t.NameAttribute, &t.Enabled, &t.BaseURL, &t.UpdatedAt)
	if err != nil {
		return nil, notFound("SAML identity provider", err)
	}
	return &t, nil
}

// Put creates or replaces the tenant's SAML IdP.
func (TenantSAMLs) Put(ctx context.Context, s tenancy.Scope, in TenantSAMLInput) (*TenantSAML, error) {
	if in.IDPMetadataXML == "" || in.IDPEntityID == "" {
		return nil, apierror.Validation("SAML identity provider metadata is required")
	}
	if _, err := s.Q.Exec(ctx, `
		INSERT INTO tenant_saml_settings
		       (tenant_id, idp_metadata_xml, idp_entity_id, email_attribute, name_attribute, enabled, base_url)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (tenant_id) DO UPDATE SET
		       idp_metadata_xml = EXCLUDED.idp_metadata_xml,
		       idp_entity_id    = EXCLUDED.idp_entity_id,
		       email_attribute  = EXCLUDED.email_attribute,
		       name_attribute   = EXCLUDED.name_attribute,
		       enabled          = EXCLUDED.enabled,
		       base_url         = EXCLUDED.base_url,
		       updated_at       = now()`,
		s.Tenant.String(), in.IDPMetadataXML, in.IDPEntityID, in.EmailAttribute, in.NameAttribute, in.Enabled, in.BaseURL); err != nil {
		return nil, err
	}
	return TenantSAMLs{}.Get(ctx, s)
}

// Delete removes the tenant's SAML IdP; sign-in falls back to OIDC.
func (TenantSAMLs) Delete(ctx context.Context, s tenancy.Scope) error {
	tag, err := s.Q.Exec(ctx, `DELETE FROM tenant_saml_settings WHERE tenant_id = $1`, s.Tenant.String())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return apierror.NotFound("SAML identity provider not found")
	}
	return nil
}

// ErrSAMLAssertionUsed reports a SAML assertion that already signed someone in.
var ErrSAMLAssertionUsed = errors.New("assertion has already been used")

// ConsumeSAMLAssertion records an accepted assertion ID until it expires and
// refuses one already recorded, so each assertion signs in at most once
// across every replica. Expired records are dropped first.
func (TenantSAMLs) ConsumeSAMLAssertion(ctx context.Context, s tenancy.Scope, assertionID string, expiresAt time.Time) error {
	if assertionID == "" || len(assertionID) > 256 {
		return apierror.Validation("SAML assertion ID is missing or too long")
	}
	if _, err := s.Q.Exec(ctx, `DELETE FROM saml_assertion_uses WHERE tenant_id = $1 AND expires_at < now()`,
		s.Tenant.String()); err != nil {
		return err
	}
	tag, err := s.Q.Exec(ctx, `
		INSERT INTO saml_assertion_uses (tenant_id, assertion_id, expires_at)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, s.Tenant.String(), assertionID, expiresAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrSAMLAssertionUsed
	}
	return nil
}
