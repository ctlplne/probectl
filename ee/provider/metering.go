// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/ctlplne/probectl/ee/billing"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/govern"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/usage"
)

// The S-T3 metering surface on the provider plane: per-tenant usage/showback,
// the billing-export feed (generic CSV / JSON Lines — the ratified first
// target), and per-tenant quotas. Attached only when the license grants the
// metering feature; absent, these routes answer not_found (hidden).

// Metering bundles the billing capability for the handler.
type Metering struct {
	Store  billing.Store
	Quotas *billing.QuotaChecker // Invalidate on quota writes; nil OK
	// SignKey is the deployment signing key (PKCS#8 Ed25519 private PEM, via
	// internal/crypto) used to sign the EXACT bytes of every usage/billing
	// export (AUD-21), so the MSP — and probectl — can prove an export's origin
	// and completeness. The attach seam always supplies it; a missing key fails
	// the export CLOSED (docs/guardrails.md G7-12) rather than serving unprovable
	// billing data.
	SignKey []byte
}

// errExportUnsigned fails a usage export CLOSED when no signing key is
// configured: an unprovable billing export (no origin/completeness proof) is
// not served (AUD-21; docs/guardrails.md G7-12). It is an unmapped error, so it
// surfaces as a redacted 500 while the real reason is logged server-side.
var errExportUnsigned = errors.New("provider: usage export cannot be signed (no deployment signing key configured); refusing to serve an unprovable export")

// Usage-export signature headers (AUD-21). The signature is an Ed25519 detached
// signature over the exact response body; the public key travels with it so a
// verifier can confirm the body is intact and was signed by the holder of that
// key. Out-of-band trust is pinned by the fingerprint, as with incident evidence.
const (
	hdrUsageSigAlg         = "X-Probectl-Usage-Signature-Alg"
	hdrUsageSig            = "X-Probectl-Usage-Signature"
	hdrUsageSigKey         = "X-Probectl-Usage-Signing-Key"
	hdrUsageSigFingerprint = "X-Probectl-Usage-Signing-Key-Fingerprint"
)

// usageWindow parses from/to with month-to-date defaults.
func usageWindow(r *http.Request, now time.Time) (time.Time, time.Time, error) {
	from := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	to := billing.PeriodStart(now).Add(billing.Period)
	if v := r.URL.Query().Get("from"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return from, to, errBadJSON{err}
		}
		from = t.UTC()
	}
	if v := r.URL.Query().Get("to"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return from, to, errBadJSON{err}
		}
		to = t.UTC()
	}
	return from, to, nil
}

func (h *Handler) usageRecords(r *http.Request) ([]billing.UsageRecord, error) {
	if h.metering == nil || h.metering.Store == nil {
		return nil, ErrNotFound // hidden-unlicensed: indistinguishable from an unknown route
	}
	from, to, err := usageWindow(r, h.svc.now())
	if err != nil {
		return nil, err
	}
	records, err := h.metering.Store.Query(r.Context(), from, to, r.URL.Query().Get("tenant_id"))
	if err != nil {
		return nil, err
	}
	rollup := r.URL.Query().Get("rollup")
	if rollup == "" {
		rollup = billing.RollupDay
	}
	if rollup != billing.RollupHour && rollup != billing.RollupDay {
		return nil, errBadJSON{strErr("rollup must be hour or day")}
	}
	return billing.Rollup(records, rollup), nil
}

func (h *Handler) handleUsage(w http.ResponseWriter, r *http.Request, _ Operator) error {
	records, err := h.usageRecords(r)
	if err != nil {
		return err
	}
	h.annotateQuotas(r.Context(), records)
	return h.writeJSON(w, http.StatusOK, map[string]any{
		"items":  records,
		"meters": billing.Meters(),
	})
}

// annotateQuotas stamps the agents/tests meters with the tenant's cap and
// whether the metered value exceeds it (DPR-081). A quota lookup failure leaves
// the record unannotated — showback truth never depends on the quota read.
func (h *Handler) annotateQuotas(ctx context.Context, records []billing.UsageRecord) {
	if h.metering == nil || h.metering.Store == nil {
		return
	}
	quotas := map[string]billing.Quota{}
	for i := range records {
		rec := &records[i]
		if rec.Meter != usage.MeterAgents && rec.Meter != usage.MeterTests {
			continue
		}
		q, ok := quotas[rec.TenantID]
		if !ok {
			loaded, err := h.metering.Store.QuotaFor(ctx, rec.TenantID)
			if err != nil {
				continue
			}
			q, quotas[rec.TenantID] = loaded, loaded
		}
		limit := q.MaxAgents
		if rec.Meter == usage.MeterTests {
			limit = q.MaxTests
		}
		if limit == nil {
			continue
		}
		ceiling := int64(*limit)
		rec.Quota = &ceiling
		rec.OverQuota = rec.Value > ceiling
	}
}

func (h *Handler) handleUsageExport(w http.ResponseWriter, r *http.Request, _ Operator) error {
	records, err := h.usageRecords(r)
	if err != nil {
		return err
	}
	// Render the export into a buffer first: the detached signature must cover
	// the EXACT bytes the operator receives, and the signature headers must be
	// set before the body is written (AUD-21).
	var (
		buf                   bytes.Buffer
		contentType, filename string
	)
	switch r.URL.Query().Get("format") {
	case "", "csv":
		contentType, filename = "text/csv; charset=utf-8", "probectl-usage.csv"
		err = billing.WriteCSV(&buf, records)
	case "jsonl":
		contentType, filename = "application/x-ndjson", "probectl-usage.jsonl"
		err = billing.WriteJSONL(&buf, records)
	default:
		return errBadJSON{strErr("format must be csv or jsonl")}
	}
	if err != nil {
		return err
	}
	if h.metering == nil || len(h.metering.SignKey) == 0 {
		return errExportUnsigned // fail closed — never serve an unprovable export
	}
	sig, err := crypto.SignEd25519(h.metering.SignKey, buf.Bytes())
	if err != nil {
		return err
	}
	pubPEM, err := crypto.PublicPEMFromPrivate(h.metering.SignKey)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, filename))
	w.Header().Set(hdrUsageSigAlg, "ed25519")
	w.Header().Set(hdrUsageSig, base64.StdEncoding.EncodeToString(sig))
	w.Header().Set(hdrUsageSigKey, base64.StdEncoding.EncodeToString(pubPEM))
	w.Header().Set(hdrUsageSigFingerprint, "sha256:"+hex.EncodeToString(crypto.Hash(pubPEM)))
	_, err = w.Write(buf.Bytes())
	return err
}

func (h *Handler) handleGetQuotas(w http.ResponseWriter, r *http.Request, _ Operator) error {
	if h.metering == nil || h.metering.Store == nil {
		return ErrNotFound
	}
	q, err := h.metering.Store.QuotaFor(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	return h.writeJSON(w, http.StatusOK, q)
}

func (h *Handler) handlePutQuotas(w http.ResponseWriter, r *http.Request, op Operator) error {
	if h.metering == nil || h.metering.Store == nil {
		return ErrNotFound
	}
	if err := h.svc.CheckWritable(); err != nil {
		return err // read-only license degrade blocks quota writes too
	}
	var in struct {
		MaxAgents *int `json:"max_agents"`
		MaxTests  *int `json:"max_tests"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if (in.MaxAgents != nil && *in.MaxAgents < 0) || (in.MaxTests != nil && *in.MaxTests < 0) {
		return errBadJSON{errNegativeQuota}
	}
	tenantID := r.PathValue("id")
	q := billing.Quota{TenantID: tenantID, MaxAgents: in.MaxAgents, MaxTests: in.MaxTests, UpdatedBy: op.Email}
	store, ok := h.metering.Store.(interface {
		SetQuotaAudited(context.Context, billing.Quota, func(context.Context, tenancy.Querier) error) error
	})
	if !ok {
		return govern.ErrAuditReceiptRequired
	}
	if err := store.SetQuotaAudited(r.Context(), q, func(ctx context.Context, qr tenancy.Querier) error {
		return h.svc.AppendQuotaAuditTx(ctx, qr, op.Email, tenantID, in.MaxAgents, in.MaxTests)
	}); err != nil {
		return err
	}
	if h.metering.Quotas != nil {
		h.metering.Quotas.Invalidate(tenantID) // visible immediately
	}
	return h.writeJSON(w, http.StatusOK, q)
}

var errNegativeQuota = strErr("quotas must be >= 0 (null = unlimited)")

type strErr string

func (e strErr) Error() string { return string(e) }

// meteringRoutes are appended to Routes() — kept here so the S-T3 surface
// stays in one file (the openapi parity test covers the union).
func meteringRoutes() []RouteDecl {
	return []RouteDecl{
		{http.MethodGet, "/provider/v1/usage"},
		{http.MethodGet, "/provider/v1/usage/export"},
		{http.MethodGet, "/provider/v1/tenants/{id}/quotas"},
		{http.MethodPut, "/provider/v1/tenants/{id}/quotas"},
	}
}
