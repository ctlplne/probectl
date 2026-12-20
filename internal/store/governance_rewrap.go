// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/govern"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

// RewrapEnvelopePseudonymKeys re-seals each tenant's pseudonym key (FX-48,
// F34) that carries an older deployment-envelope key under the active one, so
// a key rotation can retire the old key without stranding a tenant's keyed
// export tokens. tenant_governance is provider-owned, so the walk runs under
// the provider role, the only role that writes it. A row changed since the
// walk read it is left alone and counted again by the next run.
func RewrapEnvelopePseudonymKeys(ctx context.Context, pool *pgxpool.Pool, activeKeyID, fromKeyID string, dryRun, verifyOpen bool) (EnvelopeRewrapStats, error) {
	stats := EnvelopeRewrapStats{Store: "tenant_governance.pseudonym_key"}
	err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
		rows, err := q.Query(ctx, `SELECT tenant_id::text, pseudonym_key FROM tenant_governance
			WHERE pseudonym_key LIKE 'dv1:%' ORDER BY tenant_id FOR UPDATE`)
		if err != nil {
			return err
		}
		type row struct{ tenantID, sealed string }
		var candidates []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.tenantID, &r.sealed); err != nil {
				rows.Close()
				return err
			}
			candidates = append(candidates, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, candidate := range candidates {
			stats.RowsScanned++
			if err := rewrapPseudonymKey(ctx, q, candidate.tenantID, candidate.sealed, activeKeyID, fromKeyID, dryRun, verifyOpen, &stats); err != nil {
				return err
			}
		}
		return nil
	})
	return stats, err
}

func rewrapPseudonymKey(ctx context.Context, q tenancy.Querier, tenantID, sealed, activeKeyID, fromKeyID string, dryRun, verifyOpen bool, stats *EnvelopeRewrapStats) error {
	keyID, ok := tenantcrypto.DeploymentEnvelopeKeyID(sealed)
	if !ok {
		return nil
	}
	stats.ValuesScanned++
	if keyID == activeKeyID {
		stats.Active++
		if verifyOpen {
			if _, _, err := govern.OpenPseudonymKey(ctx, tenantID, sealed); err != nil {
				return err
			}
			stats.Verified++
		}
		return nil
	}
	if fromKeyID != "" && keyID != fromKeyID {
		return nil
	}
	stats.Matched++
	if dryRun {
		return nil
	}
	rewrapped, err := tenantcrypto.RewrapDeploymentEnvelope(ctx, tenantID, sealed, govern.PseudonymKeyAAD)
	if err != nil {
		return err
	}
	if newKeyID, ok := tenantcrypto.DeploymentEnvelopeKeyID(rewrapped); !ok || newKeyID != activeKeyID {
		return apierror.Internal("key rotation could not complete").
			Wrap(fmt.Errorf("tenant_governance: rewrap produced key id %q (want active %q)", newKeyID, activeKeyID))
	}
	if _, err := q.Exec(ctx, `UPDATE tenant_governance SET pseudonym_key = $2
		WHERE tenant_id = $1::uuid AND pseudonym_key = $3`, tenantID, rewrapped, sealed); err != nil {
		return err
	}
	stats.Rewrapped++
	return nil
}
