// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package nmsimport

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A PRTG live plan (FX-48, F18) reads PRTG API v2's device, group and probe
// lists one page at a time, PRTGPageLimit objects per request at an offset the
// plan's cursor holds. A full page means its list continues at the next
// offset; a shorter one ends it. After the last list, a verification pass
// reads every captured page again and must find the same normalized content
// before the plan seals.
var prtgCaptureOrder = []string{"devices", "groups", "probes"}

// PRTGHTTPSource reads only PRTG API v2's documented experimental device,
// group and probe lists. Like the LibreNMS source, an authorized caller loads
// origin and credentialRef from a tenant-owned source record under FORCE RLS;
// the CIDRs, trust roots and reference namespace are deployment policy.
// Nothing calls it by default, preserving the no-phone-home boundary.
type PRTGHTTPSource struct {
	origin        string
	credentialRef string
	client        *http.Client
	resolver      SourceTokenResolver
}

// NewPRTGHTTPSource builds a source pinned to origin within the approved
// CIDRs, resolving its API key from credentialRef inside the tenant's namespace.
func NewPRTGHTTPSource(tenantID, origin string, approved []netip.Prefix, caFile,
	credentialRef, allowedRefPrefix string, resolver SourceTokenResolver,
	timeout time.Duration) (*PRTGHTTPSource, error) {
	if resolver == nil || !allowedSourceRef(tenantID, allowedRefPrefix, credentialRef) {
		return nil, ErrSourceUnavailable
	}
	client, err := crypto.PinnedHTTPSClient(origin, approved, caFile, timeout)
	if err != nil {
		return nil, ErrSourceUnavailable
	}
	return &PRTGHTTPSource{origin: strings.TrimSuffix(origin, "/"),
		credentialRef: credentialRef, client: client, resolver: resolver}, nil
}

// prtgListPath is the documented list endpoint of a captured resource.
func prtgListPath(resource string) string {
	switch resource {
	case "devices", "groups", "probes":
		return "/api/v2/experimental/" + resource
	}
	return ""
}

// OpenPage returns one list page: at most PRTGPageLimit objects from offset.
// The query is built here from integers; no response chooses a URL.
func (s *PRTGHTTPSource) OpenPage(ctx context.Context, resource string, offset int64) (io.ReadCloser, error) {
	path := prtgListPath(resource)
	if s == nil || path == "" || offset < 0 {
		return nil, ErrSourceUnavailable
	}
	query := "limit=" + strconv.Itoa(PRTGPageLimit) + "&offset=" + strconv.FormatInt(offset, 10)
	return openSourceRequest(ctx, s.client, s.resolver, s.credentialRef, s.origin, path, query)
}

// openConfiguredPRTG returns one list page after a tenant-first plan/source
// lookup, holding a read lock on both until the request has its response.
// reviewHash is empty while the plan captures, and the frozen review hash
// when a reviewed plan is read again before apply.
func (s CaptureStore) openConfiguredPRTG(ctx context.Context, contextID, planID,
	resource string, offset int64, reviewHash string, policy LibreNMSFetchPolicy) (io.ReadCloser, error) {
	if s.pool == nil || s.audit == nil {
		return nil, ErrCaptureAuditUnavailable
	}
	if prtgListPath(resource) == "" || offset < 0 ||
		(reviewHash != "" && (len(reviewHash) != 64 || !lowerHex(reviewHash))) {
		return nil, ErrSourceUnavailable
	}
	contextID, planID, err := validCaptureIDs(contextID, planID)
	if err != nil {
		return nil, err
	}
	var body io.ReadCloser
	var fetchErr error
	err = tenancy.InTenant(ctx, s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var origin, credentialRef string
		var planVersion, sourceVersion int64
		err := sc.Q.QueryRow(ctx, `SELECT s.https_origin,s.credential_ref,
			p.source_config_version,s.config_version
			FROM nms_import_plans p JOIN nms_import_sources s
			  ON s.tenant_id=p.tenant_id AND s.context_id=p.context_id AND s.id=p.source_id
			WHERE p.tenant_id=$1 AND p.context_id=$2 AND p.id=$3
			  AND (($4='' AND p.state='capturing') OR
			       ($4<>'' AND p.review_hash=$4 AND p.state IN ('preview','applying')))
			  AND p.expires_at>clock_timestamp() AND s.source_kind='prtg' AND s.fetch_enabled
			FOR SHARE OF p,s`, sc.Tenant.String(), contextID, planID, reviewHash).
			Scan(&origin, &credentialRef, &planVersion, &sourceVersion)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPlanUnavailable
		}
		if err != nil {
			return err
		}
		if planVersion == 0 || planVersion != sourceVersion {
			return ErrPlanUnavailable
		}
		source, err := NewPRTGHTTPSource(sc.Tenant.String(), origin, policy.ApprovedCIDRs,
			policy.CAFile, credentialRef, policy.AllowedRefPrefix, policy.Resolver, policy.Timeout)
		if err != nil {
			return ErrSourceUnavailable
		}
		// An audit failure refuses the request before any network I/O.
		if err := s.audit(ctx, sc, "nms_import.source_fetch_attempted", planID,
			map[string]any{"context_id": contextID, "resource": resource, "offset": offset}); err != nil {
			return err
		}
		body, fetchErr = source.OpenPage(ctx, resource, offset)
		return nil
	})
	if err != nil || fetchErr != nil {
		if body != nil {
			body.Close()
		}
		if err != nil {
			return nil, err
		}
		return nil, ErrSourceUnavailable
	}
	return body, nil
}

// CaptureNextConfiguredStage makes exactly one configured HTTPS request for a
// live plan of either source, LibreNMS or PRTG, by the plan's own source.
func (s CaptureStore) CaptureNextConfiguredStage(ctx context.Context,
	contextID, planID string, policy LibreNMSFetchPolicy) (LiveCaptureProgress, error) {
	if s.pool == nil || s.audit == nil {
		return LiveCaptureProgress{}, ErrCaptureAuditUnavailable
	}
	contextID, planID, err := validCaptureIDs(contextID, planID)
	if err != nil {
		return LiveCaptureProgress{}, err
	}
	var source Kind
	err = tenancy.InTenant(ctx, s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		meta, err := loadCaptureMeta(ctx, sc, contextID, planID, false)
		source = meta.source
		return err
	})
	if err != nil {
		return LiveCaptureProgress{}, err
	}
	if source == PRTG {
		return s.captureNextConfiguredPRTGStage(ctx, contextID, planID, policy)
	}
	return s.CaptureNextConfiguredLibreNMSStage(ctx, contextID, planID, policy)
}

func (s CaptureStore) captureNextConfiguredPRTGStage(ctx context.Context,
	contextID, planID string, policy LibreNMSFetchPolicy) (LiveCaptureProgress, error) {
	step, err := s.AcquireConfiguredLibreNMSStage(ctx, contextID, planID)
	if err != nil {
		return LiveCaptureProgress{}, err
	}
	defer step.Zeroize()
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = s.ReleaseConfiguredLibreNMSStage(cleanup, contextID, planID, step)
	}()
	if step.Stage == "complete" {
		hash, err := s.sealCompletedConfiguredPRTG(ctx, contextID, planID, step)
		if err != nil {
			return LiveCaptureProgress{}, err
		}
		return LiveCaptureProgress{CompletedStage: "complete", NextStage: "sealed", SnapshotHash: hash}, nil
	}
	verify := strings.HasPrefix(step.Stage, "verify_")
	resource := strings.TrimPrefix(step.Stage, "verify_")
	offset, err := prtgCursorOffset(step.GroupID)
	if err != nil {
		return LiveCaptureProgress{}, err
	}
	body, err := s.openConfiguredPRTG(ctx, contextID, planID, resource, offset, "", policy)
	if err != nil {
		return LiveCaptureProgress{}, err
	}
	defer body.Close()
	snapshot, err := parsePRTGTreePage(body, strings.TrimSuffix(resource, "s"))
	if err != nil {
		return LiveCaptureProgress{}, ErrInvalidPage
	}
	var tenantID string
	var meta captureMeta
	err = tenancy.InTenant(ctx, s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		tenantID = sc.Tenant.String()
		var readErr error
		meta, readErr = loadCaptureMeta(ctx, sc, contextID, planID, false)
		return readErr
	})
	if err != nil {
		return LiveCaptureProgress{}, err
	}
	if meta.source != PRTG || meta.state != "capturing" {
		return LiveCaptureProgress{}, ErrPlanUnavailable
	}
	if verify {
		return s.verifyConfiguredPRTGPage(ctx, contextID, planID, step, resource, offset,
			snapshot, tenantID, meta)
	}
	if _, err := s.appendSnapshot(ctx, contextID, planID, step.StartPage, resource,
		step.StartRow, tenantID, meta, snapshot, step.leaseHash()); err != nil {
		return LiveCaptureProgress{}, err
	}
	rows := len(snapshot.Rows)
	return s.finishConfiguredStage(ctx, contextID, planID, step, step.StartPage+1,
		step.StartRow+int64(rows), PRTG, func(context.Context, tenancy.Scope) (string, string, error) {
			return nextPRTGCaptureStage(resource, offset, rows)
		})
}

// prtgCursorOffset reads a PRTG list's offset from the plan cursor; an empty
// cursor is offset 0.
func prtgCursorOffset(cursor string) (int64, error) {
	if cursor == "" {
		return 0, nil
	}
	offset, err := strconv.ParseInt(cursor, 10, 64)
	if err != nil || offset <= 0 || strconv.FormatInt(offset, 10) != cursor {
		return 0, ErrPlanUnavailable
	}
	return offset, nil
}

// nextPRTGCaptureStage is the stage after one captured page of rows: the same
// list at the next offset after a full page, else the next list, then the
// verification pass from the first list.
func nextPRTGCaptureStage(resource string, offset int64, rows int) (string, string, error) {
	if rows == PRTGPageLimit {
		return resource, strconv.FormatInt(offset+int64(rows), 10), nil
	}
	for i, list := range prtgCaptureOrder {
		if list != resource {
			continue
		}
		if i+1 < len(prtgCaptureOrder) {
			return prtgCaptureOrder[i+1], "", nil
		}
		return "verify_" + prtgCaptureOrder[0], "", nil
	}
	return "", "", ErrPlanUnavailable
}

// verifyConfiguredPRTGPage compares one re-read page with the page the
// capture pass stored for the same list and offset. It never copies rows.
func (s CaptureStore) verifyConfiguredPRTGPage(ctx context.Context, contextID, planID string,
	step LiveCaptureStep, resource string, offset int64, snapshot Snapshot,
	tenantID string, meta captureMeta) (LiveCaptureProgress, error) {
	var receipt liveStageReceipt
	err := tenancy.InTenant(ctx, s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var verified bool
		err := sc.Q.QueryRow(ctx, `SELECT start_page,end_page,start_row,end_row,
			verified_at IS NOT NULL FROM nms_import_capture_steps
			WHERE tenant_id=$1 AND context_id=$2 AND plan_id=$3
			  AND resource_kind=$4 AND group_external_id=$5`,
			tenantID, contextID, planID, resource, step.GroupID).
			Scan(&receipt.startPage, &receipt.endPage, &receipt.startRow, &receipt.endRow, &verified)
		if errors.Is(err, pgx.ErrNoRows) || verified {
			return ErrPlanUnavailable
		}
		return err
	})
	if err != nil {
		return LiveCaptureProgress{}, err
	}
	if receipt.endPage != receipt.startPage+1 || receipt.endRow-receipt.startRow != int64(len(snapshot.Rows)) {
		return LiveCaptureProgress{}, ErrInvalidPage
	}
	rows, err := normalizePlanPage(tenantID, contextID, meta.instance, meta.generation,
		meta.source, snapshot, receipt.startRow)
	if err != nil {
		return LiveCaptureProgress{}, ErrInvalidPage
	}
	hash, err := normalizedPageHash(tenantID, contextID, meta.instance, meta.generation,
		meta.source, meta.policy, resource, receipt.startPage, receipt.startRow, rows)
	if err != nil {
		return LiveCaptureProgress{}, ErrInvalidPage
	}
	err = tenancy.InTenant(ctx, s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var storedResource, storedHash string
		var storedFirst, storedRows int64
		err := sc.Q.QueryRow(ctx, `SELECT resource_kind,first_row,row_count,page_hash
			FROM nms_import_pages WHERE tenant_id=$1 AND context_id=$2 AND plan_id=$3
			  AND page_number=$4`, tenantID, contextID, planID, receipt.startPage).
			Scan(&storedResource, &storedFirst, &storedRows, &storedHash)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidPage
		}
		if err != nil {
			return err
		}
		if storedResource != resource || storedFirst != receipt.startRow ||
			storedRows != int64(len(rows)) || storedHash != hash {
			return ErrInvalidPage
		}
		return nil
	})
	if err != nil {
		return LiveCaptureProgress{}, err
	}
	next := int64(len(rows)) + offset
	return s.finishConfiguredVerification(ctx, contextID, planID, step, resource, receipt, PRTG,
		func(ctx context.Context, sc tenancy.Scope) (string, string, error) {
			return nextPRTGVerifyStage(ctx, sc, contextID, planID, resource, next)
		})
}

// nextPRTGVerifyStage follows the captured steps: the same list at the next
// offset when the capture pass read a page there, else the next list's first
// page, then completion.
func nextPRTGVerifyStage(ctx context.Context, sc tenancy.Scope, contextID, planID,
	resource string, nextOffset int64) (string, string, error) {
	var more bool
	if err := sc.Q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM nms_import_capture_steps
		WHERE tenant_id=$1 AND context_id=$2 AND plan_id=$3 AND resource_kind=$4
		  AND group_external_id=$5)`, sc.Tenant.String(), contextID, planID, resource,
		strconv.FormatInt(nextOffset, 10)).Scan(&more); err != nil {
		return "", "", err
	}
	if more {
		return "verify_" + resource, strconv.FormatInt(nextOffset, 10), nil
	}
	for i, list := range prtgCaptureOrder {
		if list != resource {
			continue
		}
		if i+1 < len(prtgCaptureOrder) {
			return "verify_" + prtgCaptureOrder[i+1], "", nil
		}
		return "complete", "", nil
	}
	return "", "", ErrPlanUnavailable
}

// sealCompletedConfiguredPRTG seals a plan whose every captured page was read
// again and matched, and whose step rows add up to the cursor.
func (s CaptureStore) sealCompletedConfiguredPRTG(ctx context.Context,
	contextID, planID string, step LiveCaptureStep) (string, error) {
	err := tenancy.InTenant(ctx, s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		meta, err := loadCaptureMeta(ctx, sc, contextID, planID, false)
		if err != nil {
			return err
		}
		if meta.source != PRTG || meta.configVersion == 0 || meta.state != "capturing" {
			return ErrPlanUnavailable
		}
		var valid bool
		err = sc.Q.QueryRow(ctx, `SELECT coalesce(capture_lease_hash=$4 AND
			capture_lease_until>clock_timestamp(),false)
			FROM nms_import_plans WHERE tenant_id=$1 AND context_id=$2 AND id=$3
			  AND capture_stage='complete' AND capture_start_page=$5 AND capture_start_row=$6`,
			sc.Tenant.String(), contextID, planID, step.leaseHash(),
			step.StartPage, step.StartRow).Scan(&valid)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPlanUnavailable
		}
		if err != nil {
			return err
		}
		if !valid {
			return ErrPlanUnavailable
		}
		var total, unverified, lists, pages, rows int64
		err = sc.Q.QueryRow(ctx, `SELECT count(*),
			count(*) FILTER (WHERE verified_at IS NULL),
			count(DISTINCT resource_kind) FILTER (WHERE group_external_id=''),
			coalesce(sum(end_page-start_page),0),coalesce(sum(end_row-start_row),0)
			FROM nms_import_capture_steps
			WHERE tenant_id=$1 AND context_id=$2 AND plan_id=$3`,
			sc.Tenant.String(), contextID, planID).
			Scan(&total, &unverified, &lists, &pages, &rows)
		if err != nil {
			return err
		}
		if total == 0 || unverified != 0 || lists != int64(len(prtgCaptureOrder)) ||
			pages != step.StartPage || rows != step.StartRow {
			return ErrInvalidPage
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return s.Seal(ctx, contextID, planID, step.StartPage, step.StartRow)
}

// VerifyNextConfiguredForApply re-reads one server-selected endpoint of a
// reviewed live plan of either source, LibreNMS or PRTG, before apply. It
// makes no destination write.
func (s CaptureStore) VerifyNextConfiguredForApply(ctx context.Context,
	contextID, planID, snapshotHash, reviewHash string,
	policy LibreNMSFetchPolicy) (ApplyVerificationProgress, error) {
	if s.pool == nil || s.audit == nil {
		return ApplyVerificationProgress{}, ErrCaptureAuditUnavailable
	}
	ids, plan, err := reviewPlanIDs(contextID, planID)
	if err != nil {
		return ApplyVerificationProgress{}, ErrPlanUnavailable
	}
	var source Kind
	err = tenancy.InTenant(ctx, s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		meta, err := loadCaptureMeta(ctx, sc, ids, plan, false)
		source = meta.source
		return err
	})
	if err != nil {
		return ApplyVerificationProgress{}, err
	}
	if source == PRTG {
		return s.verifyNextConfiguredPRTGForApply(ctx, ids, plan, snapshotHash, reviewHash, policy)
	}
	return s.VerifyNextConfiguredLibreNMSForApply(ctx, contextID, planID, snapshotHash, reviewHash, policy)
}

// verifyNextConfiguredPRTGForApply reads one captured PRTG page again and
// requires the reviewed content; any change marks the plan stale.
func (s CaptureStore) verifyNextConfiguredPRTGForApply(ctx context.Context,
	contextID, planID, snapshotHash, reviewHash string,
	policy LibreNMSFetchPolicy) (ApplyVerificationProgress, error) {
	if len(snapshotHash) != 64 || !lowerHex(snapshotHash) || len(reviewHash) != 64 || !lowerHex(reviewHash) {
		return ApplyVerificationProgress{}, ErrPlanUnavailable
	}
	step, receipt, ready, err := s.acquireApplyVerification(ctx, contextID, planID, snapshotHash, reviewHash)
	if err != nil {
		return ApplyVerificationProgress{}, err
	}
	if ready {
		return ApplyVerificationProgress{NextStage: "ready", Ready: true}, nil
	}
	defer step.Zeroize()
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = s.releaseApplyVerification(cleanup, contextID, planID, reviewHash, step)
	}()
	offset, err := prtgCursorOffset(step.GroupID)
	if err != nil || receipt.endPage != receipt.startPage+1 {
		return ApplyVerificationProgress{}, ErrPlanUnavailable
	}
	body, err := s.openConfiguredPRTG(ctx, contextID, planID, step.Stage, offset, reviewHash, policy)
	if err != nil {
		return ApplyVerificationProgress{}, err
	}
	defer body.Close()
	snapshot, err := parsePRTGTreePage(body, strings.TrimSuffix(step.Stage, "s"))
	if err != nil {
		return ApplyVerificationProgress{}, ErrInvalidPage
	}
	err = s.matchReviewedPRTGPage(ctx, contextID, planID, snapshotHash, step, receipt, snapshot)
	if errors.Is(err, ErrSourceDrift) {
		markCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		if staleErr := s.markApplySourceStale(markCtx, contextID, planID, reviewHash, step); staleErr != nil {
			return ApplyVerificationProgress{}, staleErr
		}
	}
	if err != nil {
		return ApplyVerificationProgress{}, err
	}
	return s.finishApplyVerification(ctx, contextID, planID, snapshotHash, reviewHash, step, receipt)
}

// matchReviewedPRTGPage compares one re-read page with the stored page of the
// reviewed snapshot under the plan's current lease.
func (s CaptureStore) matchReviewedPRTGPage(ctx context.Context, contextID, planID, snapshotHash string,
	step LiveCaptureStep, receipt liveStageReceipt, snapshot Snapshot) error {
	return tenancy.InTenant(ctx, s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		tenantID := sc.Tenant.String()
		meta, err := loadCaptureMeta(ctx, sc, contextID, planID, false)
		if err != nil {
			return err
		}
		if meta.snapshotHash != snapshotHash || (meta.state != "preview" && meta.state != "applying") {
			return ErrPlanUnavailable
		}
		rows, err := normalizePlanPage(tenantID, contextID, meta.instance, meta.generation,
			meta.source, snapshot, receipt.startRow)
		if err != nil {
			return ErrInvalidPage
		}
		hash, err := normalizedPageHash(tenantID, contextID, meta.instance, meta.generation,
			meta.source, meta.policy, step.Stage, receipt.startPage, receipt.startRow, rows)
		if err != nil {
			return ErrInvalidPage
		}
		var storedResource, storedHash string
		var storedFirst, storedRows int64
		var leaseValid bool
		if err := sc.Q.QueryRow(ctx, `SELECT coalesce(p.capture_lease_hash=$4 AND
			p.capture_lease_until>clock_timestamp(),false),r.resource_kind,
			r.first_row,r.row_count,r.page_hash
			FROM nms_import_plans p JOIN nms_import_pages r
			  ON r.tenant_id=p.tenant_id AND r.context_id=p.context_id AND r.plan_id=p.id
			WHERE p.tenant_id=$1 AND p.context_id=$2 AND p.id=$3 AND r.page_number=$5`,
			tenantID, contextID, planID, step.leaseHash(), receipt.startPage).Scan(&leaseValid,
			&storedResource, &storedFirst, &storedRows, &storedHash); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrSourceDrift
			}
			return err
		}
		if !leaseValid {
			return ErrCaptureBusy
		}
		if storedResource != step.Stage || storedFirst != receipt.startRow ||
			storedRows != int64(len(rows)) || storedHash != hash ||
			receipt.endRow-receipt.startRow != int64(len(rows)) {
			return ErrSourceDrift
		}
		return nil
	})
}
