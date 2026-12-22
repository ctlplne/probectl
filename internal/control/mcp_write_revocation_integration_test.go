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
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/fairness"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
)

// mcpWriter is one tenant's token and the user and role behind it.
type mcpWriter struct{ tenant, user, role, token, tokenID string }

func newMCPWriter(t *testing.T, pool *pgxpool.Pool, tenant string) mcpWriter {
	t.Helper()
	w := mcpWriter{tenant: tenant}
	if _, err := pool.Exec(t.Context(), `INSERT INTO tenant_governance (tenant_id,ai_remote_egress)
		VALUES ($1,true) ON CONFLICT (tenant_id) DO UPDATE SET ai_remote_egress=true`, tenant); err != nil {
		t.Fatal(err)
	}
	var err error
	if w.token, err = auth.RandomToken(); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.InTenant(tenancy.WithTenant(t.Context(), tenancy.ID(tenant)), pool, func(ctx context.Context, sc tenancy.Scope) error {
		user, err := (store.Users{}).Create(ctx, sc, "writer@"+tenant+".example.test", "MCP writer")
		if err != nil {
			return err
		}
		role, err := (store.Roles{}).Create(ctx, sc, "mcp-writer", "MCP writer", "write proof")
		if err != nil {
			return err
		}
		w.user, w.role = user.ID, role.ID
		for _, permission := range []string{permTagsRead, permTagsWrite} {
			if err := (store.Roles{}).AddPermission(ctx, sc, role.ID, permission); err != nil {
				return err
			}
		}
		return (store.RoleBindings{}).Bind(ctx, sc, "user", user.ID, role.ID)
	}); err != nil {
		t.Fatal(err)
	}
	if w.tokenID, err = store.NewMCPTokens(pool).CreateWithLifetime(t.Context(), tenant, w.user, "mcp-writer",
		crypto.Hash([]byte(w.token)), time.Now().Add(time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	return w
}

// createTagOverMCP asks for a new tag key and returns the raw answer.
func createTagOverMCP(ctx context.Context, server *httptest.Server, w mcpWriter, key string) (string, error) {
	const wire = "2026-07-28"
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
		"_meta": map[string]any{
			"io.modelcontextprotocol/protocolVersion":    wire,
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		},
		"name": "tag_definition_write", "arguments": map[string]any{"action": "create", "input": map[string]any{"key": key}},
	}})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	for name, value := range map[string]string{
		"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
		"Authorization": "Bearer " + w.token, "MCP-Protocol-Version": wire,
		"Mcp-Method": "tools/call", "Mcp-Name": "tag_definition_write",
	} {
		req.Header.Set(name, value)
	}
	response, err := server.Client().Do(req)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return string(raw), err
}

// A token that is revoked, or whose user loses access, while a tool is running
// must not complete the tool's write. And a revocation that arrives during the
// write waits for it, so "revoked" means nothing of that token is still to come.
func TestMCPWriteStopsWhenItsTokenIsRevokedMidCall(t *testing.T) {
	core, db := setupAPIServerWithLatest(t, nil)
	pool := db.Pool()
	testsupport.LockPostgresPublicCatalog(t, pool)
	neighbor := newMCPWriter(t, pool, freshTenant(t, db, "mcp-revoke-neighbor"))
	policy := fairness.DefaultPolicy()
	policy.QueriesPerMin = 10000
	core.WithFairness(fairness.NewGate(policy, nil))
	cfg := &config.Config{}
	server := NewMCPServerWithPolicyLoader(cfg, core.log, pool, pathstore.NewMemory(), 0,
		NewAIEgressGate(cfg, core.log, pool), nil, nil, core.MCPPolicyLoader(), AISources{NativeFlow: core})
	socket := httptest.NewTLSServer(server.HTTPHandler(NewMCPAuthenticator(pool, NewTenantStatusCache(pool, 0), false)))
	t.Cleanup(socket.Close)

	saved := func(t *testing.T, w mcpWriter) (n int) {
		t.Helper()
		if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM tenant_tag_definitions WHERE tenant_id=$1`, w.tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// hold makes every statement on table wait until the returned function runs.
	hold := func(t *testing.T, table string) (release func()) {
		t.Helper()
		tx, err := pool.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		release = func() { _ = tx.Rollback(context.Background()) }
		t.Cleanup(release)
		if _, err := tx.Exec(t.Context(), `LOCK TABLE `+table+` IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		return release
	}
	waiting := func(t *testing.T, statement string) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			var blocked bool
			if err := pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
				WHERE wait_event_type='Lock' AND datname=current_database() AND query LIKE $1)`, statement).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
			if blocked {
				return
			}
		}
		t.Fatalf("nothing waited on %q", statement)
	}
	type answer struct {
		body string
		err  error
	}
	call := func(ctx context.Context, w mcpWriter, key string) <-chan answer {
		done := make(chan answer, 1)
		go func() {
			body, err := createTagOverMCP(ctx, socket, w, key)
			done <- answer{body, err}
		}()
		return done
	}
	inTenant := func(w mcpWriter, fn func(context.Context, tenancy.Scope) error) error {
		return tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.ID(w.tenant)), pool, fn)
	}
	revoke := func(w mcpWriter) error {
		return inTenant(w, func(ctx context.Context, sc tenancy.Scope) error {
			_, err := store.NewMCPTokens(pool).RevokeByIDScoped(ctx, sc, w.tokenID)
			return err
		})
	}

	for name, withdraw := range map[string]func(mcpWriter) error{
		"token revoked": revoke,
		"user deactivated": func(w mcpWriter) error {
			_, err := pool.Exec(context.Background(), `UPDATE users SET status='disabled' WHERE tenant_id=$1 AND id=$2`, w.tenant, w.user)
			return err
		},
		"role removed": func(w mcpWriter) error {
			return inTenant(w, func(ctx context.Context, sc tenancy.Scope) error {
				return (store.RoleBindings{}).Unbind(ctx, sc, "user", w.user, w.role)
			})
		},
	} {
		t.Run(name+" before the write", func(t *testing.T) {
			w := newMCPWriter(t, pool, freshTenant(t, db, "mcp-revoke"))
			// The caller is known; the tool has not started its transaction yet.
			release := hold(t, "abac_policies")
			done := call(t.Context(), w, "late")
			waiting(t, `%abac_policies%`)
			if err := withdraw(w); err != nil {
				t.Fatal(err)
			}
			release()
			got := <-done
			if got.err != nil {
				t.Fatal(got.err)
			}
			if n := saved(t, w); n != 0 {
				t.Fatalf("the tool saved %d tags without authority; it answered %s", n, got.body)
			}
			if strings.Contains(got.body, "structuredContent") && !strings.Contains(got.body, `"isError":true`) {
				t.Fatalf("a refused write answered as a success: %s", got.body)
			}
			if ok := <-call(t.Context(), neighbor, "key_"+strings.ReplaceAll(name, " ", "_")); ok.err != nil || !strings.Contains(ok.body, "structuredContent") {
				t.Fatalf("the other tenant's token stopped working: %v %s", ok.err, ok.body)
			}
		})
	}

	t.Run("token revoked during the write", func(t *testing.T) {
		w := newMCPWriter(t, pool, freshTenant(t, db, "mcp-revoke"))
		release := hold(t, "tenant_tag_definitions")
		done := call(t.Context(), w, "in_time")
		waiting(t, `%tenant_tag_definitions%`)
		revoked := make(chan error, 1)
		go func() { revoked <- revoke(w) }()
		waiting(t, `UPDATE mcp_tokens SET revoked_at%`)
		select {
		case err := <-revoked:
			t.Fatalf("the revocation returned (%v) while the write was still open", err)
		default:
		}
		release()
		got := <-done
		if err := <-revoked; err != nil || got.err != nil {
			t.Fatal(err, got.err)
		}
		if n := saved(t, w); n != 1 {
			t.Fatalf("%d tags after a write that began before the revocation, want 1", n)
		}
		if !strings.Contains(got.body, `"key"`) && !strings.Contains(got.body, "may already be saved") {
			t.Fatalf("the answer hides that the change was saved: %s", got.body)
		}
		if late := <-call(t.Context(), w, "after"); late.err != nil || strings.Contains(late.body, "structuredContent") || saved(t, w) != 1 {
			t.Fatalf("the revoked token still writes: %v %s", late.err, late.body)
		}
	})
}
