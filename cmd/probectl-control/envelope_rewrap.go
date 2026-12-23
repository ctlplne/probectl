// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/enroll"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

type envelopeRewrapReceipt struct {
	Mode                 string                      `json:"mode"`
	ActiveKeyID          string                      `json:"active_key_id"`
	FromKeyID            string                      `json:"from_key_id,omitempty"`
	VerifyRetiredKeyID   string                      `json:"verify_retired_key_id,omitempty"`
	Stores               []store.EnvelopeRewrapStats `json:"stores"`
	Total                store.EnvelopeRewrapStats   `json:"total"`
	ProviderAuditEventID int64                       `json:"provider_audit_event_id,omitempty"`
}

var reconcileProviderWORMBeforeEnvelopeMutation = func(
	ctx context.Context,
	cfg *config.Config,
	db *store.DB,
	log *slog.Logger,
) error {
	_, err := buildReconciledAuditWORM(ctx, cfg, db, log)
	return err
}

var rewrapTenantKeysForEnvelope = rewrapTenantKeysEnvelope

func runEnvelopeRewrap(ctx context.Context, cfg *config.Config, db *store.DB, log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("envelope-rewrap", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "inventory only; do not update sealed values or append an audit event")
	fromKeyID := fs.String("from-key-id", "", "only rewrap values stamped with this retired deployment-envelope key id")
	verifyRetiredKeyID := fs.String("verify-retired-key-id", "", "verify this retired key id has no remaining ciphertext and all other values open")
	jsonOut := fs.Bool("json", false, "emit the no-secret receipt as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if cfg.EnvelopeKeyID == "" {
		return fmt.Errorf("envelope-rewrap: PROBECTL_ENVELOPE_KEY_ID must name the active key")
	}
	mode := "execute"
	verifyOpen := false
	if *dryRun {
		mode = "dry-run"
	}
	if *verifyRetiredKeyID != "" {
		mode = "verify"
		verifyOpen = true
		*dryRun = true
		*fromKeyID = *verifyRetiredKeyID
	}
	if *fromKeyID == cfg.EnvelopeKeyID {
		return fmt.Errorf("envelope-rewrap: from-key-id %q is the active key id", *fromKeyID)
	}
	// Authenticate the separate managed-key maintenance login before any other
	// store is mutated. A missing or overprivileged credential must not leave a
	// partially rewrapped deployment with no provider-audit receipt.
	if _, err := rewrapTenantKeysForEnvelope(ctx, cfg, db, cfg.EnvelopeKeyID, *fromKeyID, true, false); err != nil {
		return fmt.Errorf("envelope-rewrap managed-key admission: %w", err)
	}
	if !*dryRun && cfg.AuditWORMDir != "" {
		if err := reconcileProviderWORMBeforeEnvelopeMutation(ctx, cfg, db, log); err != nil {
			return fmt.Errorf("envelope-rewrap provider audit admission: %w", err)
		}
	}

	// The rewrap spans many transactions, so it goes on record before the first
	// one: if it stops half way, or its closing receipt cannot be written, the
	// provider stream still says that sealed values changed, and from which key.
	if !*dryRun {
		if _, err := audit.ProviderAppend(ctx, db.Pool(), "system", "envelope.rewrap_started", "deployment-envelope", map[string]any{
			"active_key_id": cfg.EnvelopeKeyID,
			"from_key_id":   *fromKeyID,
		}); err != nil {
			return fmt.Errorf("envelope-rewrap audit: nothing was changed: %w", err)
		}
	}

	receipt, err := collectEnvelopeRewrap(ctx, cfg, db, cfg.EnvelopeKeyID, *fromKeyID, *dryRun, verifyOpen)
	if err != nil {
		return err
	}
	receipt.Mode = mode
	receipt.ActiveKeyID = cfg.EnvelopeKeyID
	receipt.FromKeyID = *fromKeyID
	receipt.VerifyRetiredKeyID = *verifyRetiredKeyID

	if *verifyRetiredKeyID != "" && receipt.Total.Matched != 0 {
		_ = writeEnvelopeRewrapReceipt(*jsonOut, receipt)
		return fmt.Errorf("envelope-rewrap: retired key id %q still appears in %d sealed value(s)", *verifyRetiredKeyID, receipt.Total.Matched)
	}
	if !*dryRun {
		ev, err := audit.ProviderAppend(ctx, db.Pool(), "system", "envelope.rewrap", "deployment-envelope", map[string]any{
			"active_key_id": cfg.EnvelopeKeyID,
			"from_key_id":   *fromKeyID,
			"stores":        receipt.Stores,
			"total":         receipt.Total,
		})
		if err != nil {
			return fmt.Errorf("envelope-rewrap audit: %w", err)
		}
		receipt.ProviderAuditEventID = ev.Seq
		log.Info("deployment envelope rewrap audited", "seq", ev.Seq, "rewrapped", receipt.Total.Rewrapped)
	}
	return writeEnvelopeRewrapReceipt(*jsonOut, receipt)
}

func collectEnvelopeRewrap(ctx context.Context, cfg *config.Config, db *store.DB, activeKeyID, fromKeyID string, dryRun bool, verifyOpen bool) (envelopeRewrapReceipt, error) {
	var receipt envelopeRewrapReceipt
	tenants, err := store.NewTenants(db.Pool()).List(ctx)
	if err != nil {
		return receipt, err
	}
	alertTotal := store.EnvelopeRewrapStats{Store: "alert_rules.channels"}
	// PLAT-04: tenant_idp.client_secret_sealed is sealed with the same
	// deployment envelope, so it must be in the rewrap set too — otherwise a
	// retired key stays live for every tenant's SSO secret while verify reports
	// success. Both per-tenant stores are walked in the SAME tenant scope.
	idpTotal := store.EnvelopeRewrapStats{Store: "tenant_idp.client_secret_sealed"}
	channelTotal := store.EnvelopeRewrapStats{Store: "notification_channels.spec"}
	exportTotal := store.EnvelopeRewrapStats{Store: "otlp_exports.secret"}
	for _, tn := range tenants {
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tn.ID)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			stats, err := (store.AlertRules{}).RewrapEnvelopeSecrets(ctx, sc, activeKeyID, fromKeyID, dryRun, verifyOpen)
			if err != nil {
				return err
			}
			alertTotal.Add(stats)
			idpStats, err := (store.TenantIDPs{}).RewrapEnvelopeSecrets(ctx, sc, activeKeyID, fromKeyID, dryRun, verifyOpen)
			if err != nil {
				return err
			}
			idpTotal.Add(idpStats)
			channelStats, err := (store.NotificationChannels{}).RewrapEnvelopeSecrets(ctx, sc, activeKeyID, fromKeyID, dryRun, verifyOpen)
			if err != nil {
				return err
			}
			channelTotal.Add(channelStats)
			exportStats, err := (store.OTLPExports{}).RewrapEnvelopeSecrets(ctx, sc, activeKeyID, fromKeyID, dryRun, verifyOpen)
			if err != nil {
				return err
			}
			exportTotal.Add(exportStats)
			return nil
		}); err != nil {
			return receipt, err
		}
	}
	receipt.Stores = append(receipt.Stores, alertTotal)
	receipt.Total.Add(alertTotal)
	receipt.Stores = append(receipt.Stores, idpTotal)
	receipt.Total.Add(idpTotal)
	receipt.Stores = append(receipt.Stores, channelTotal, exportTotal)
	receipt.Total.Add(channelTotal)
	receipt.Total.Add(exportTotal)

	// FX-48 (F34): each tenant's pseudonym key is sealed with the same
	// deployment envelope on its provider-owned governance row.
	pseudonymStats, err := store.RewrapEnvelopePseudonymKeys(ctx, db.Pool(), activeKeyID, fromKeyID, dryRun, verifyOpen)
	if err != nil {
		return receipt, err
	}
	receipt.Stores = append(receipt.Stores, pseudonymStats)
	receipt.Total.Add(pseudonymStats)

	agentStats, err := enroll.RewrapAgentCA(ctx, db.Pool(), activeKeyID, fromKeyID, dryRun, verifyOpen)
	if err != nil {
		return receipt, err
	}
	receipt.Stores = append(receipt.Stores, agentStats)
	receipt.Total.Add(agentStats)

	// CRY-02: re-seal managed per-tenant KEKs (ee/tenantkeys) too, so a
	// deployment-envelope rotation can fully retire the old key. The core-only
	// build's twin returns zero.
	tkStats, err := rewrapTenantKeysForEnvelope(ctx, cfg, db, activeKeyID, fromKeyID, dryRun, verifyOpen)
	if err != nil {
		return receipt, err
	}
	receipt.Stores = append(receipt.Stores, tkStats)
	receipt.Total.Add(tkStats)

	// PLAT-04: provider-operator TOTP secrets are sealed with the same deployment
	// envelope, so a rotation must re-seal them too (and verify must fail closed
	// while they carry the retired key) — otherwise retiring the old key locks
	// every provider operator out of the console. The core-only build's twin
	// returns zero.
	ptStats, err := rewrapProviderTOTPEnvelope(ctx, cfg, db, activeKeyID, fromKeyID, dryRun, verifyOpen)
	if err != nil {
		return receipt, err
	}
	receipt.Stores = append(receipt.Stores, ptStats)
	receipt.Total.Add(ptStats)
	return receipt, nil
}

func writeEnvelopeRewrapReceipt(jsonOut bool, receipt envelopeRewrapReceipt) error {
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(receipt)
	}
	fmt.Fprintf(os.Stdout, "envelope-rewrap %s: active=%s from=%s values=%d matched=%d rewrapped=%d verified=%d audit_seq=%d\n",
		receipt.Mode, receipt.ActiveKeyID, receipt.FromKeyID, receipt.Total.ValuesScanned,
		receipt.Total.Matched, receipt.Total.Rewrapped, receipt.Total.Verified, receipt.ProviderAuditEventID)
	for _, st := range receipt.Stores {
		fmt.Fprintf(os.Stdout, "  %s: rows=%d values=%d active=%d matched=%d rewrapped=%d verified=%d\n",
			st.Store, st.RowsScanned, st.ValuesScanned, st.Active, st.Matched, st.Rewrapped, st.Verified)
	}
	return nil
}
