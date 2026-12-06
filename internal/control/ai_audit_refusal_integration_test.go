// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/tenancy"
)

func TestAIAuditRefusalPreventsResponseAndPersistence(t *testing.T) {
	db := changeDB(t)
	tenant := freshTenant(t, db, "ai-audit-refusal")
	cfg := &config.Config{AuthMode: "dev", AIPersistAnswers: true, AIMaxEvidence: 20,
		HSTSEnabled: true, HSTSMaxAge: time.Hour}
	srv := New(cfg, logging.New(io.Discard, "error", "json"), db, db.Pool(), nil, nil).
		WithTenantStatus(NewTenantStatusCache(db.Pool(), 0))
	var actions []string
	srv.routeAudit = func(_ *http.Request, action, _ string, _ map[string]any) error {
		actions = append(actions, action)
		return errors.New("injected audit append failure")
	}
	for _, tc := range []struct {
		path   string
		body   map[string]any
		action string
	}{
		{"/v1/ai/ask", map[string]any{"question": "What happened?"}, "ai.ask"},
		{"/v1/ai/author", map[string]any{"prompt": "monitor https://example.test/health"}, "ai.author"},
	} {
		rec := apiReq(t, srv.Handler(), http.MethodPost, tc.path, tenant, tc.body)
		if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "root_cause") ||
			strings.Contains(rec.Body.String(), "example.test") {
			t.Fatalf("%s audit refusal: status=%d body=%s", tc.path, rec.Code, rec.Body)
		}
		if len(actions) == 0 || actions[len(actions)-1] != tc.action {
			t.Fatalf("%s audit action=%q, want %q", tc.path, actions[len(actions)-1], tc.action)
		}
	}
	ctx := tenancy.WithTenant(context.Background(), tenancy.ID(tenant))
	if err := tenancy.InTenant(ctx, db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		var retained int
		if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM ai_answers WHERE tenant_id=$1`, tenant).Scan(&retained); err != nil {
			return err
		}
		if retained != 0 {
			t.Errorf("unaudited answer persisted: %d", retained)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
