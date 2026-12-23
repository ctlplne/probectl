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
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

// OTLPExport is where a tenant sends its test results as OpenTelemetry metrics.
type OTLPExport struct {
	Endpoint string
	// Header and Secret are the one header that the receiver knows the tenant by.
	Header, Secret string
	Enabled        bool
	// SentUntil is how far the results have been sent.
	SentUntil            time.Time
	LastSentAt, FailedAt *time.Time
	Problem              string
	UpdatedAt            time.Time
}

// OTLPExports keeps one destination for each tenant.
type OTLPExports struct{}

var otlpExportAAD = []byte("otlp-exports-secret")

// Get returns the tenant's destination, or a not-found error.
func (OTLPExports) Get(ctx context.Context, s tenancy.Scope) (OTLPExport, error) {
	var e OTLPExport
	err := s.Q.QueryRow(ctx, `SELECT endpoint, header, secret, enabled, sent_until, last_sent_at, failed_at, problem, updated_at
		FROM otlp_exports WHERE tenant_id = $1`, s.Tenant.String()).
		Scan(&e.Endpoint, &e.Header, &e.Secret, &e.Enabled, &e.SentUntil, &e.LastSentAt, &e.FailedAt, &e.Problem, &e.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return OTLPExport{}, apierror.NotFound("this tenant sends its results nowhere yet")
	}
	if err != nil || e.Secret == "" {
		return e, err
	}
	plain, err := tenantcrypto.Open(ctx, s.Tenant.String(), e.Secret, otlpExportAAD)
	e.Secret = string(plain)
	return e, err
}

// Save sets the destination. What was measured before it was turned on is not sent.
func (x OTLPExports) Save(ctx context.Context, s tenancy.Scope, e OTLPExport) (OTLPExport, error) {
	sealed := ""
	if e.Secret != "" {
		var err error
		if sealed, err = tenantcrypto.Seal(ctx, s.Tenant.String(), []byte(e.Secret), otlpExportAAD); err != nil {
			return OTLPExport{}, err
		}
	}
	if _, err := s.Q.Exec(ctx, `INSERT INTO otlp_exports AS x (tenant_id, endpoint, header, secret, enabled) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id) DO UPDATE SET endpoint = EXCLUDED.endpoint, header = EXCLUDED.header, secret = EXCLUDED.secret,
			enabled = EXCLUDED.enabled, failed_at = NULL, problem = '', updated_at = now(),
			sent_until = CASE WHEN x.enabled AND EXCLUDED.enabled THEN x.sent_until ELSE now() END`,
		s.Tenant.String(), e.Endpoint, e.Header, sealed, e.Enabled); err != nil {
		return OTLPExport{}, err
	}
	return x.Get(ctx, s)
}

// Delete forgets the destination.
func (OTLPExports) Delete(ctx context.Context, s tenancy.Scope) error {
	tag, err := s.Q.Exec(ctx, `DELETE FROM otlp_exports WHERE tenant_id = $1`, s.Tenant.String())
	if err == nil && tag.RowsAffected() == 0 {
		return apierror.NotFound("this tenant sends its results nowhere yet")
	}
	return err
}

// Sent records that every result up to until is on its way out: sent says whether there was
// any. A destination that changed meanwhile keeps its own mark.
func (OTLPExports) Sent(ctx context.Context, s tenancy.Scope, updatedAt, until time.Time, sent bool) error {
	_, err := s.Q.Exec(ctx, `UPDATE otlp_exports SET sent_until = GREATEST(sent_until, $3), failed_at = NULL, problem = '',
			last_sent_at = CASE WHEN $4 THEN now() ELSE last_sent_at END
		WHERE tenant_id = $1 AND updated_at = $2`, s.Tenant.String(), updatedAt, until, sent)
	return err
}

// Failed records why the last results did not arrive. They are tried again.
func (OTLPExports) Failed(ctx context.Context, s tenancy.Scope, updatedAt time.Time, problem string) error {
	_, err := s.Q.Exec(ctx, `UPDATE otlp_exports SET failed_at = now(), problem = left($3, 300) WHERE tenant_id = $1 AND updated_at = $2`,
		s.Tenant.String(), updatedAt, problem)
	return err
}

// RewrapEnvelopeSecrets seals the stored header values again under the active key.
func (OTLPExports) RewrapEnvelopeSecrets(ctx context.Context, s tenancy.Scope, activeKeyID, fromKeyID string, dryRun, verifyOpen bool) (EnvelopeRewrapStats, error) {
	return rewrapSealed(ctx, s, "otlp_exports.secret", otlpExportAAD, activeKeyID, fromKeyID, dryRun, verifyOpen,
		`SELECT tenant_id::text, secret FROM otlp_exports WHERE tenant_id = $1 AND secret LIKE 'dv1:%'`,
		`UPDATE otlp_exports SET secret = $3 WHERE tenant_id = $1 AND tenant_id::text = $2`)
}
