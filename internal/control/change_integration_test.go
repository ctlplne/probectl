// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/change"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/migrate"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/migrations"
)

func changeDB(t *testing.T) *store.DB {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, integrationDSN(), 5, 0, 5*time.Second)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := db.Ping(ctx); err != nil {
		db.Close()
		testsupport.SkipOrFatal(t, "no database available: %v", err)
	}
	if _, err := migrate.New(migrations.FS, nil).Apply(ctx, db.Pool()); err != nil {
		db.Close()
		t.Fatalf("apply migrations: %v", err)
	}
	t.Cleanup(db.Close)
	return db
}

func buildChangeHandler(db *store.DB, webhooks map[string]config.ChangeWebhook) http.Handler {
	cfg := &config.Config{HSTSEnabled: true, HSTSMaxAge: time.Hour, AuthMode: "dev",
		ChangeWebhooks: webhooks, ChangeCorrelationWindow: 24 * time.Hour, AIMaxEvidence: 50}
	return New(cfg, logging.New(io.Discard, "error", "json"), db, db.Pool(), nil, nil).Handler()
}

func freshTenant(t *testing.T, db *store.DB, prefix string) string {
	t.Helper()
	tn, err := store.NewTenants(db.Pool()).Create(context.Background(),
		fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()), prefix)
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	return tn.ID
}

func seedChange(t *testing.T, db *store.DB, tenant string, ev change.Event) {
	t.Helper()
	ctx := tenancy.WithTenant(context.Background(), tenancy.ID(tenant))
	if err := tenancy.InTenant(ctx, db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		_, e := store.ChangeEvents{}.Create(ctx, sc, ev)
		return e
	}); err != nil {
		t.Fatalf("seed change: %v", err)
	}
}

func postWebhook(t *testing.T, h http.Handler, provider, id string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/ingest/changes/"+provider+"/"+id, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func hmacSig(secret string, body []byte) string {
	return "sha256=" + hex.EncodeToString(crypto.Sign([]byte(secret), body))
}

func genericSig(secret, timestamp string, body []byte) string {
	payload := make([]byte, 0, len(timestamp)+1+len(body))
	payload = append(payload, timestamp...)
	payload = append(payload, '.')
	payload = append(payload, body...)
	return "sha256=" + hex.EncodeToString(crypto.Sign([]byte(secret), payload))
}

func signedGenericHeaders(secret string, body []byte, deliveryID string, now time.Time) map[string]string {
	ts := strconv.FormatInt(now.Unix(), 10)
	return map[string]string{
		change.GenericDeliveryIDHeader: deliveryID,
		change.GenericTimestampHeader:  ts,
		change.GenericSignatureHeader:  genericSig(secret, ts, body),
	}
}

func countTenantRows(t *testing.T, db *store.DB, tenant, sql string, args ...any) int {
	t.Helper()
	var n int
	ctx := tenancy.WithTenant(context.Background(), tenancy.ID(tenant))
	if err := tenancy.InTenant(ctx, db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		return sc.Q.QueryRow(ctx, sql, args...).Scan(&n)
	}); err != nil {
		t.Fatalf("count tenant rows: %v", err)
	}
	return n
}

// A validly-signed delivery is accepted, normalized, and lands on the tenant's
// change timeline.
func TestChangeWebhookIngestAndTimeline(t *testing.T) {
	db := changeDB(t)
	tenant := freshTenant(t, db, "chg")
	id, secret := "wh-"+tenant[:8], "topsecret-"+tenant[:8]
	h := buildChangeHandler(db, map[string]config.ChangeWebhook{id: {TenantID: tenant, Provider: "generic", Secret: secret}})

	body := []byte(`{"kind":"deploy","title":"deploy payments-api to prod","target":"api.example.com","actor":"ci"}`)
	rec := postWebhook(t, h, "generic", id, body, signedGenericHeaders(secret, body, "delivery-"+tenant[:8], time.Now().UTC()))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("ingest: %d %s", rec.Code, rec.Body)
	}
	rec = apiReq(t, h, http.MethodGet, "/v1/changes", tenant, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "deploy payments-api to prod") {
		t.Fatalf("timeline missing the ingested change: %d %s", rec.Code, rec.Body)
	}
}

// Unsigned, forged, and unknown-id deliveries are rejected and never persisted —
// a forged change event cannot reach the timeline or RCA (guardrail 12).
func TestChangeWebhookRejectsUnsignedAndForged(t *testing.T) {
	db := changeDB(t)
	tenant := freshTenant(t, db, "chgsec")
	id, secret := "wh-"+tenant[:8], "realsecret"
	h := buildChangeHandler(db, map[string]config.ChangeWebhook{id: {TenantID: tenant, Provider: "generic", Secret: secret}})
	body := []byte(`{"title":"sneaky deploy","target":"api.example.com"}`)

	if rec := postWebhook(t, h, "generic", id, body, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("unsigned: code = %d, want 401", rec.Code)
	}
	if rec := postWebhook(t, h, "generic", id, body, signedGenericHeaders("wrong-secret", body, "forged-"+tenant[:8], time.Now().UTC())); rec.Code != http.StatusUnauthorized {
		t.Errorf("forged: code = %d, want 401", rec.Code)
	}
	if rec := postWebhook(t, h, "generic", "no-such-id", body, signedGenericHeaders(secret, body, "unknown-"+tenant[:8], time.Now().UTC())); rec.Code != http.StatusUnauthorized {
		t.Errorf("unknown id: code = %d, want 401", rec.Code)
	}
	if rec := apiReq(t, h, http.MethodGet, "/v1/changes", tenant, nil); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "sneaky deploy") {
		t.Errorf("a rejected delivery must not persist: %s", rec.Body)
	}
}

// One tenant cannot inject another tenant's change events: the event's tenant is
// bound to the verified credential (never the payload), and a delivery to another
// tenant's webhook fails its HMAC.
func TestChangeWebhookTenantIsolation(t *testing.T) {
	db := changeDB(t)
	tenantA := freshTenant(t, db, "chgA")
	tenantB := freshTenant(t, db, "chgB")
	idA, secretA := "whA-"+tenantA[:8], "secretA"
	idB, secretB := "whB-"+tenantB[:8], "secretB"
	h := buildChangeHandler(db, map[string]config.ChangeWebhook{
		idA: {TenantID: tenantA, Provider: "generic", Secret: secretA},
		idB: {TenantID: tenantB, Provider: "generic", Secret: secretB},
	})

	body := []byte(`{"title":"A-only deploy","target":"a.example.com"}`)
	if rec := postWebhook(t, h, "generic", idA, body, signedGenericHeaders(secretA, body, "delivery-"+tenantA[:8], time.Now().UTC())); rec.Code != http.StatusAccepted {
		t.Fatalf("A ingest: %d %s", rec.Code, rec.Body)
	}
	if rec := apiReq(t, h, http.MethodGet, "/v1/changes", tenantA, nil); !strings.Contains(rec.Body.String(), "A-only deploy") {
		t.Errorf("A should see its own change: %s", rec.Body)
	}
	if rec := apiReq(t, h, http.MethodGet, "/v1/changes", tenantB, nil); strings.Contains(rec.Body.String(), "A-only deploy") {
		t.Errorf("B must NOT see A's change: %s", rec.Body)
	}
	// B signs with its own secret but targets A's webhook → HMAC fails → rejected.
	if rec := postWebhook(t, h, "generic", idA, body, signedGenericHeaders(secretB, body, "cross-"+tenantA[:8], time.Now().UTC())); rec.Code != http.StatusUnauthorized {
		t.Errorf("cross-tenant injection must be rejected: code = %d", rec.Code)
	}
}

// Replaying the exact same signed provider delivery is an idempotent success:
// the delivery receipt is updated, but no second change event or audit row is
// appended.
func TestChangeWebhookDeduplicatesSignedDeliveries(t *testing.T) {
	db := changeDB(t)
	now := time.Now().UTC().Truncate(time.Second)

	cases := []struct {
		name     string
		provider string
		body     []byte
		headers  func(secret, tenant string, body []byte) map[string]string
	}{
		{
			name:     "generic",
			provider: "generic",
			body:     []byte(`{"kind":"deploy","title":"dedupe generic deploy","target":"api.example.com","actor":"ci"}`),
			headers: func(secret, tenant string, body []byte) map[string]string {
				return signedGenericHeaders(secret, body, "generic-delivery-"+tenant[:8], now)
			},
		},
		{
			name:     "github",
			provider: "github",
			body: []byte(`{"ref":"refs/heads/main","compare":"https://github.example/acme/shop/compare","pusher":{"name":"alice"},
				"repository":{"full_name":"acme/shop"},"head_commit":{"id":"deadbeef","message":"fix checkout","url":"https://github.example/acme/shop/commit/deadbeef","timestamp":"` + now.Format(time.RFC3339) + `"},
				"commits":[{"id":"deadbeef"}]}`),
			headers: func(secret, tenant string, body []byte) map[string]string {
				return map[string]string{
					change.GitHubDeliveryHeader:  "github-delivery-" + tenant[:8],
					change.GitHubSignatureHeader: hmacSig(secret, body),
					"X-GitHub-Event":             "push",
				}
			},
		},
		{
			name:     "gitlab",
			provider: "gitlab",
			body: []byte(`{"ref":"refs/heads/main","user_name":"carol","checkout_sha":"99aa",
				"project":{"path_with_namespace":"team/svc","web_url":"https://gitlab.example/team/svc"},
				"commits":[{"message":"bump","url":"https://gitlab.example/team/svc/-/commit/99aa"}]}`),
			headers: func(secret, tenant string, _ []byte) map[string]string {
				return map[string]string{
					change.GitLabEventUUIDHeader: "gitlab-delivery-" + tenant[:8],
					change.GitLabTokenHeader:     secret,
					"X-Gitlab-Event":             "Push Hook",
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenant := freshTenant(t, db, "chgreplay")
			id, secret := "wh-"+tc.provider+"-"+tenant[:8], "secret-"+tc.provider+"-"+tenant[:8]
			h := buildChangeHandler(db, map[string]config.ChangeWebhook{id: {TenantID: tenant, Provider: tc.provider, Secret: secret}})
			headers := tc.headers(secret, tenant, tc.body)

			first := postWebhook(t, h, tc.provider, id, tc.body, headers)
			if first.Code != http.StatusAccepted {
				t.Fatalf("first delivery: %d %s", first.Code, first.Body)
			}
			replay := postWebhook(t, h, tc.provider, id, tc.body, headers)
			if replay.Code != http.StatusAccepted {
				t.Fatalf("replay delivery: %d %s", replay.Code, replay.Body)
			}
			if !strings.Contains(replay.Body.String(), `"duplicate":true`) {
				t.Fatalf("replay should be reported as duplicate success: %s", replay.Body)
			}

			if got := countTenantRows(t, db, tenant, `SELECT count(*) FROM change_events WHERE source = $1`, tc.provider); got != 1 {
				t.Fatalf("change event count = %d, want 1", got)
			}
			if got := countTenantRows(t, db, tenant, `SELECT count(*) FROM audit_events WHERE action = 'change.ingest' AND target = $1`, id); got != 1 {
				t.Fatalf("audit ingest count = %d, want 1", got)
			}
			if got := countTenantRows(t, db, tenant, `SELECT COALESCE(sum(duplicate_count), 0)::int FROM webhook_deliveries WHERE credential_id = $1 AND provider = $2`, id, tc.provider); got != 1 {
				t.Fatalf("delivery duplicate count = %d, want 1", got)
			}
		})
	}
}

// AUTHZ-19 (sub-issue 2): a suspended/offboarded tenant's webhook is refused
// before the delivery is processed (403, no event stored), and the refusal does
// not name the tenant.
func TestChangeWebhookRefusesSuspendedTenant(t *testing.T) {
	db := changeDB(t)
	tenant := freshTenant(t, db, "chgsusp")
	id, secret := "wh-"+tenant[:8], "suspend-secret-0123456789abcdef0123"
	cfg := &config.Config{HSTSEnabled: true, HSTSMaxAge: time.Hour, AuthMode: "dev",
		ChangeWebhooks:          map[string]config.ChangeWebhook{id: {TenantID: tenant, Provider: "generic", Secret: secret}},
		ChangeCorrelationWindow: 24 * time.Hour, AIMaxEvidence: 50}
	h := New(cfg, logging.New(io.Discard, "error", "json"), db, db.Pool(), nil, nil).
		WithTenantStatus(&fakeStatus{statuses: map[string]string{tenant: "suspended"}}).
		Handler()

	body := []byte(`{"kind":"deploy","title":"suspended-tenant deploy","target":"api.example.com","actor":"ci"}`)
	rec := postWebhook(t, h, "generic", id, body, signedGenericHeaders(secret, body, "susp-"+tenant[:8], time.Now().UTC()))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("suspended tenant webhook: code = %d, want 403; body=%s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), tenant) {
		t.Fatalf("refusal must not name the tenant: %s", rec.Body)
	}
	if got := countTenantRows(t, db, tenant, `SELECT count(*) FROM change_events`); got != 0 {
		t.Fatalf("a suspended tenant's webhook must store no event; change_events = %d, want 0", got)
	}
}

// AUTHZ-19 (sub-issue 3): replay protection survives a rotated delivery-id
// header. The SAME signed body re-sent under a NEW delivery id is a duplicate
// (the server-computed body fingerprint catches it) and is not re-stored; a
// genuinely different body is stored.
func TestChangeWebhookDedupesReplayedBodyWithNewDeliveryID(t *testing.T) {
	db := changeDB(t)
	tenant := freshTenant(t, db, "chgfp")
	id, secret := "wh-"+tenant[:8], "fingerprint-secret-0123456789abcdef"
	h := buildChangeHandler(db, map[string]config.ChangeWebhook{id: {TenantID: tenant, Provider: "generic", Secret: secret}})
	now := time.Now().UTC()

	body := []byte(`{"kind":"deploy","title":"replayed deploy","target":"api.example.com","actor":"ci"}`)

	first := postWebhook(t, h, "generic", id, body, signedGenericHeaders(secret, body, "delivery-A", now))
	if first.Code != http.StatusAccepted || strings.Contains(first.Body.String(), `"duplicate":true`) {
		t.Fatalf("first delivery: %d %s", first.Code, first.Body)
	}

	// Same body, NEW delivery id, re-signed with a fresh timestamp: a duplicate.
	replay := postWebhook(t, h, "generic", id, body, signedGenericHeaders(secret, body, "delivery-B", now.Add(time.Second)))
	if replay.Code != http.StatusAccepted {
		t.Fatalf("replay delivery: %d %s", replay.Code, replay.Body)
	}
	if !strings.Contains(replay.Body.String(), `"duplicate":true`) {
		t.Fatalf("a replay with a NEW delivery id must be reported as duplicate: %s", replay.Body)
	}
	if got := countTenantRows(t, db, tenant, `SELECT count(*) FROM change_events`); got != 1 {
		t.Fatalf("a replayed body must not be re-stored; change_events = %d, want 1", got)
	}

	// A genuinely DIFFERENT body (new delivery id) is stored.
	body2 := []byte(`{"kind":"deploy","title":"genuinely new deploy","target":"db.internal","actor":"ci"}`)
	fresh := postWebhook(t, h, "generic", id, body2, signedGenericHeaders(secret, body2, "delivery-C", now.Add(2*time.Second)))
	if fresh.Code != http.StatusAccepted || strings.Contains(fresh.Body.String(), `"duplicate":true`) {
		t.Fatalf("a different body must be stored fresh: %d %s", fresh.Code, fresh.Body)
	}
	if got := countTenantRows(t, db, tenant, `SELECT count(*) FROM change_events`); got != 2 {
		t.Fatalf("a different body must add an event; change_events = %d, want 2", got)
	}
}

// An incident surfaces the recent changes that share its target within the window,
// ranked as candidate causes; unrelated changes are not surfaced.
func TestIncidentChangesCorrelation(t *testing.T) {
	db := changeDB(t)
	h := buildChangeHandler(db, nil)
	tenant := freshTenant(t, db, "chgcorr")
	now := time.Now().UTC().Truncate(time.Second)

	seedChange(t, db, tenant, change.Event{Source: "generic", Kind: change.KindDeploy,
		Title: "deploy web to prod", Target: "api.example.com", OccurredAt: now.Add(-5 * time.Minute)})
	seedChange(t, db, tenant, change.Event{Source: "generic", Kind: change.KindDeploy,
		Title: "deploy db", Target: "db.internal", OccurredAt: now.Add(-3 * time.Minute)})

	c := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	inc, err := c.Ingest(context.Background(), incident.Signal{TenantID: tenant, Plane: "network",
		Kind: "alert.firing", Severity: incident.SeverityWarning, Title: "latency to api",
		Target: "api.example.com", OccurredAt: now})
	if err != nil {
		t.Fatal(err)
	}

	rec := apiReq(t, h, http.MethodGet, "/v1/incidents/"+inc.ID+"/changes", tenant, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("incident changes: %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "deploy web to prod") {
		t.Errorf("the correlated change should be surfaced: %s", body)
	}
	if strings.Contains(body, "deploy db") {
		t.Errorf("an unrelated change must not correlate: %s", body)
	}
}

func TestIncidentChangesKeepPreIncidentCandidateAfterLaterChangeFlood(t *testing.T) {
	db := changeDB(t)
	h := buildChangeHandler(db, nil)
	tenantA := freshTenant(t, db, "chg-flood-a")
	tenantB := freshTenant(t, db, "chg-flood-b")
	incidentAt := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	seedChange(t, db, tenantA, change.Event{Source: "generic", Kind: change.KindDeploy,
		Title: "owned pre-incident deploy", Target: "api.example.com", OccurredAt: incidentAt.Add(-5 * time.Minute)})
	seedChange(t, db, tenantB, change.Event{Source: "generic", Kind: change.KindDeploy,
		Title: "foreign pre-incident deploy", Target: "api.example.com", OccurredAt: incidentAt.Add(-5 * time.Minute)})
	seedChange(t, db, tenantA, change.Event{Source: "generic", Kind: change.KindDeploy,
		Title: "owned skew-grace deploy", Target: "api.example.com", OccurredAt: incidentAt.Add(4 * time.Minute)})
	correlator := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	inc, err := correlator.Ingest(context.Background(), incident.Signal{TenantID: tenantA, Plane: "network",
		Kind: "alert.firing", Severity: incident.SeverityWarning, Title: "latency to api",
		Target: "api.example.com", OccurredAt: incidentAt})
	if err != nil {
		t.Fatal(err)
	}
	ctx := tenancy.WithTenant(context.Background(), tenancy.ID(tenantA))
	if err := tenancy.InTenant(ctx, db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `INSERT INTO change_events
			(tenant_id, source, kind, title, target, attributes, occurred_at, received_at)
			SELECT $1, 'generic', 'deploy', 'later change ' || n, $2, '{}'::jsonb, $3, now()
			FROM generate_series(1, 501) AS n`, tenantA, "api.example.com", incidentAt.Add(30*time.Minute))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rec := apiReq(t, h, http.MethodGet, "/v1/incidents/"+inc.ID+"/changes", tenantA, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "owned pre-incident deploy") ||
		!strings.Contains(rec.Body.String(), "owned skew-grace deploy") ||
		strings.Contains(rec.Body.String(), "foreign pre-incident deploy") ||
		strings.Contains(rec.Body.String(), "later change") {
		t.Fatalf("incident change window lost the owned causal candidate or crossed tenant/time scope: %d %s", rec.Code, rec.Body)
	}
	// A flood inside the eligible window can exhaust the source limit. The
	// response must say that its candidate view is incomplete, even if none of
	// the retained rows matches the incident target.
	if err := tenancy.InTenant(ctx, db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `INSERT INTO change_events
			(tenant_id, source, kind, title, target, attributes, occurred_at, received_at)
			SELECT $1, 'generic', 'deploy', 'unrelated in-window ' || n, 'unrelated.example', '{}'::jsonb, $2, now()
			FROM generate_series(1, 501) AS n`, tenantA, incidentAt.Add(-time.Minute))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rec = apiReq(t, h, http.MethodGet, "/v1/incidents/"+inc.ID+"/changes", tenantA, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"truncated":true`) {
		t.Fatalf("bounded candidate query hid source truncation: %d %s", rec.Code, rec.Body)
	}
}

func TestAIChangeSourceKeepsRelevantCandidateAfterUnrelatedFlood(t *testing.T) {
	db := changeDB(t)
	tenantA := freshTenant(t, db, "ai-change-flood-a")
	tenantB := freshTenant(t, db, "ai-change-flood-b")
	incidentAt := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	for _, tenant := range []string{tenantA, tenantB} {
		seedChange(t, db, tenant, change.Event{Source: "generic", Kind: change.KindDeploy,
			Title: "relevant pre-incident deploy", Target: "api.example.com", OccurredAt: incidentAt.Add(-5 * time.Minute)})
	}
	if err := tenancy.InTenant(tenancy.WithTenant(t.Context(), tenancy.ID(tenantA)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `INSERT INTO change_events
			(tenant_id, source, kind, title, target, attributes, occurred_at, received_at)
			SELECT $1, 'generic', 'deploy', 'unrelated change ' || n, 'other.example.com', '{}'::jsonb, $2, now()
			FROM generate_series(1, 501) AS n`, tenantA, incidentAt.Add(-time.Minute))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rng := incidentEvidenceQuestion(&incident.Incident{
		ID: "ai-change-flood", Target: "api.example.com", StartedAt: incidentAt, LastSeenAt: incidentAt.Add(5 * time.Minute),
	}, 24*time.Hour).Range
	src := changeEventsSource{pool: db.Pool()}
	for _, tc := range []struct {
		tenant string
		want   string
	}{
		{tenantA, "relevant pre-incident deploy"}, {tenantB, "relevant pre-incident deploy"},
	} {
		rows, err := src.QueryEvents(t.Context(), tc.tenant, map[string]string{"target": "api.example.com"}, rng, 2)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0]["title"] != tc.want {
			t.Fatalf("tenant %s AI change evidence lost its relevant row: %+v", tc.tenant, rows)
		}
	}
	if err := tenancy.InTenant(tenancy.WithTenant(t.Context(), tenancy.ID(tenantA)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `INSERT INTO change_events
			(tenant_id, source, kind, title, target, attributes, occurred_at, received_at)
			SELECT $1, 'generic', 'deploy', 'scan-budget canary ' || n, 'other.example.com', '{}'::jsonb, $2, now()
			FROM generate_series(1, 10000) AS n`, tenantA, incidentAt.Add(-30*time.Second))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if rows, err := src.QueryEvents(t.Context(), tenantA, map[string]string{"target": "api.example.com"}, rng, 2); err == nil || !strings.Contains(err.Error(), "bounded scan budget") {
		t.Fatalf("incomplete scan appeared complete: rows=%+v err=%v", rows, err)
	}
}

// The redacted device archive is projected into both change surfaces at read
// time. The projection stays tenant-bound, exposes only identifiers/hashes, and
// correlates to an incident only when target and time match.
func TestConfigDriftProjectsIntoTimelineAndIncidentTenantScoped(t *testing.T) {
	db := changeDB(t)
	tenantA := freshTenant(t, db, "cfgchangeA")
	tenantB := freshTenant(t, db, "cfgchangeB")
	now := time.Now().UTC().Truncate(time.Second)
	// The public timeline reads the production PostgreSQL projection rather
	// than the separate memory-only projection used by unit tests.
	ops := device.NewPostgresOpsStore(db.Pool())
	originals := map[string][]device.ConfigVersion{}
	for _, tenant := range []string{tenantA, tenantB} {
		for i, content := range []string{
			"hostname edge-r1\ninterface Ethernet1\n shutdown\nsnmp-server community private",
			"hostname edge-r1\ninterface Ethernet1\n no shutdown\nsnmp-server community public",
		} {
			archived, err := ops.ArchiveConfig(tenancy.WithTenant(t.Context(), tenancy.ID(tenant)), device.ConfigVersion{
				TenantID: tenant,
				Device:   "edge-r1",
				Content:  content,
				Source:   "integration",
				ObservedAt: now.Add(
					time.Duration(i-1) * time.Minute,
				),
			})
			if err != nil {
				t.Fatal(err)
			}
			originals[tenant] = append(originals[tenant], archived)
		}
	}

	cfg := &config.Config{
		HSTSEnabled: true, HSTSMaxAge: time.Hour, AuthMode: "dev",
		ChangeCorrelationWindow: 24 * time.Hour, AIMaxEvidence: 50,
	}
	server := New(cfg, logging.New(io.Discard, "error", "json"), db, db.Pool(), nil, nil).
		WithDeviceOps(ops)
	h := server.Handler()

	timelineA := apiReq(t, h, http.MethodGet, "/v1/changes", tenantA, nil)
	if timelineA.Code != http.StatusOK {
		t.Fatalf("tenant A timeline: %d %s", timelineA.Code, timelineA.Body)
	}
	bodyA := timelineA.Body.String()
	previousA, currentA, currentB := originals[tenantA][0].ID, originals[tenantA][1].ID, originals[tenantB][1].ID
	if !strings.Contains(bodyA, `"id":"device-config:`+currentA+`"`) ||
		!strings.Contains(bodyA, `"current_id":"`+currentA+`"`) ||
		!strings.Contains(bodyA, `"previous_id":"`+previousA+`"`) {
		t.Fatalf("tenant A timeline lacks exact config projection: %s", bodyA)
	}
	if strings.Contains(bodyA, "community private") || strings.Contains(bodyA, "community public") {
		t.Fatalf("timeline leaked config content: %s", bodyA)
	}

	timelineB := apiReq(t, h, http.MethodGet, "/v1/changes", tenantB, nil)
	if timelineB.Code != http.StatusOK {
		t.Fatalf("tenant B timeline: %d %s", timelineB.Code, timelineB.Body)
	}
	if strings.Contains(timelineB.Body.String(), `"current_id":"`+currentA+`"`) {
		t.Fatalf("tenant B received tenant A's config reference: %s", timelineB.Body)
	}
	if !strings.Contains(timelineB.Body.String(), `"current_id":"`+currentB+`"`) {
		t.Fatalf("tenant B did not receive its own projected config: %s", timelineB.Body)
	}

	correlator := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	inc, err := correlator.Ingest(context.Background(), incident.Signal{
		TenantID: tenantA, Plane: "device", Kind: "device.config_drift",
		Severity: incident.SeverityWarning, Title: "edge config drift",
		Target: "edge-r1", OccurredAt: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	candidates := apiReq(t, h, http.MethodGet, "/v1/incidents/"+inc.ID+"/changes", tenantA, nil)
	if candidates.Code != http.StatusOK ||
		!strings.Contains(candidates.Body.String(), `"id":"device-config:`+currentA+`"`) {
		t.Fatalf("incident did not receive its same-target config candidate: %d %s", candidates.Code, candidates.Body)
	}
	if strings.Contains(candidates.Body.String(), currentB) {
		t.Fatalf("incident received a foreign-tenant config candidate: %s", candidates.Body)
	}
}

// The AI RCA cites the likely change: a deploy to the subject becomes evidence the
// answer references.
func TestRCACitesChange(t *testing.T) {
	db := changeDB(t)
	h := buildChangeHandler(db, nil)
	tenant := freshTenant(t, db, "chgrca")
	now := time.Now().UTC()

	seedChange(t, db, tenant, change.Event{Source: "github", Kind: change.KindDeploy,
		Title: "deploy payments-api to prod", Target: "api.example.com", Actor: "alice",
		OccurredAt: now.Add(-10 * time.Minute)})

	rec := apiReq(t, h, http.MethodPost, "/v1/ai/ask", tenant,
		map[string]any{"question": "what changed for api.example.com? any recent deploy?"})
	if rec.Code != http.StatusOK {
		t.Fatalf("ai ask: %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "deploy payments-api to prod") {
		t.Errorf("RCA should cite the change as evidence: %s", rec.Body)
	}
}

// The console explains an incident over the time that it lasted, and what broke it
// was changed before that. A web test names a port, a deploy tool the host. Another
// tenant's release of the same host is never named, and a question without an
// incident keeps to the range that was asked for.
func TestAnExplanationNamesTheReleaseBeforeTheIncident(t *testing.T) {
	db := changeDB(t)
	h := buildChangeHandler(db, nil)
	began := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Minute)
	c := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	tenants := []string{freshTenant(t, db, "whya"), freshTenant(t, db, "whyb")}
	releases := []string{"shop release 42", "till release 7"}
	incidents := make([]string, len(tenants))
	for i, tenant := range tenants {
		seedChange(t, db, tenant, change.Event{Source: "generic", Kind: change.KindDeploy,
			Title: releases[i], Target: "shop.example.com", OccurredAt: began.Add(-5 * time.Minute)})
		inc, err := c.Ingest(context.Background(), incident.Signal{TenantID: tenant, Plane: "network",
			Kind: "alert.firing", Severity: incident.SeverityCritical, Title: "checkout failing",
			Target: "shop.example.com:443", OccurredAt: began})
		if err != nil {
			t.Fatal(err)
		}
		incidents[i] = inc.ID
	}
	ask := func(tenant string, subject map[string]string) string {
		t.Helper()
		rec := apiReq(t, h, http.MethodPost, "/v1/ai/ask", tenant, map[string]any{
			"question": "What happened, and why?", "subject": subject,
			"range": map[string]any{"start": began, "end": began.Add(10 * time.Minute)},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("ask: %d %s", rec.Code, rec.Body)
		}
		return rec.Body.String()
	}
	for i, tenant := range tenants {
		answer := ask(tenant, map[string]string{"incident_id": incidents[i], "target": "shop.example.com:443"})
		if !strings.Contains(answer, releases[i]) || strings.Contains(answer, releases[1-i]) {
			t.Errorf("tenant %d's explanation does not name its own release alone: %s", i, answer)
		}
		if answer := ask(tenant, map[string]string{"target": "shop.example.com:443"}); strings.Contains(answer, releases[i]) {
			t.Errorf("a question about 10 minutes names a release from before them: %s", answer)
		}
	}
}

// AI/RCA evidence must obey both sides of the planned query window. A change that
// occurs after the question's end time is future evidence; it must not be cited
// just because it is newer than the start time.
func TestAIAskExcludesFutureChangeEvidence(t *testing.T) {
	db := changeDB(t)
	h := buildChangeHandler(db, nil)
	tenant := freshTenant(t, db, "chgrcafuture")
	now := time.Now().UTC().Truncate(time.Second)

	seedChange(t, db, tenant, change.Event{Source: "github", Kind: change.KindDeploy,
		Title: "deploy payments-api in current window", Target: "api.example.com", Actor: "alice",
		OccurredAt: now.Add(-10 * time.Minute)})
	seedChange(t, db, tenant, change.Event{Source: "github", Kind: change.KindDeploy,
		Title: "deploy payments-api after query end", Target: "api.example.com", Actor: "mallory",
		OccurredAt: now.Add(2 * time.Hour)})

	rec := apiReq(t, h, http.MethodPost, "/v1/ai/ask", tenant,
		map[string]any{"question": "what changed for api.example.com? any recent deploy?"})
	if rec.Code != http.StatusOK {
		t.Fatalf("ai ask: %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if strings.Contains(body, "deploy payments-api after query end") {
		t.Fatalf("RCA cited future change evidence outside the query end: %s", body)
	}
	if !strings.Contains(body, "deploy payments-api in current window") {
		t.Fatalf("RCA should still cite in-window change evidence: %s", body)
	}
}
