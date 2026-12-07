// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	aimcp "github.com/ctlplne/probectl/internal/ai/mcp"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/control"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/fairness"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

type mcpStdioRuntime struct {
	server   *aimcp.Server
	fairGate *fairness.Gate
}

func newMCPStdioRuntime(
	cfg *config.Config,
	log *slog.Logger,
	db *store.DB,
	pathStore pathstore.Store,
	sources ...control.AISources,
) mcpStdioRuntime {
	gate := newFairnessGate(cfg, db.Pool())
	var egressGate *ai.EgressGate
	if len(sources) > 0 && sources[0].NativeFlow != nil {
		sources[0].NativeFlow.WithFairness(gate)
		egressGate = sources[0].NativeFlow.AIEgressGate()
	} else {
		egressGate = control.NewAIEgressGate(cfg, log, db.Pool())
	}
	return mcpStdioRuntime{
		server:   control.NewMCPServer(cfg, log, db.Pool(), pathStore, cfg.MCPRatePerMin, egressGate, gate, nil, sources...),
		fairGate: gate,
	}
}

// runMCPStdio runs the MCP server over stdio — the local transport (e.g. for
// Claude Desktop). The token comes from PROBECTL_MCP_TOKEN. The caller has already
// pointed the logger at stderr so stdout stays a clean JSON-RPC channel.
func runMCPStdio(cfg *config.Config, log *slog.Logger, db *store.DB) error {
	token := os.Getenv("PROBECTL_MCP_TOKEN")
	if token == "" {
		return fmt.Errorf("PROBECTL_MCP_TOKEN is required for mcp-stdio")
	}
	// AUTHZ-12: the stdio transport enforces the same tenant-lifecycle and MFA
	// gates as the HTTP listener and /v1.
	authenticator := control.NewMCPAuthenticator(db.Pool(), control.NewTenantStatusCache(db.Pool(), 0), cfg.RequireMFA)
	p, err := authenticator.Authenticate(context.Background(), token)
	if err != nil {
		return fmt.Errorf("authenticate mcp token: %w", err)
	}
	pathAuth, err := datastoreBasicAuthFactory(cfg.PathStoreMode == "clickhouse", cfg.ClickHouseBasicAuthFile)
	if err != nil {
		return fmt.Errorf("mcp path store credentials: %w", err)
	}
	pathClient, err := datastoreBasicAuthClient(cfg.PathStoreMode == "clickhouse", cfg.PathStoreURL, pathAuth)
	if err != nil {
		return fmt.Errorf("mcp path store credentials: %w", err)
	}
	pathStore, err := pathstore.NewRetainedWithClient(cfg.PathStoreMode, cfg.PathStoreURL, cfg.PathRetentionDays, pathClient)
	if err != nil {
		return fmt.Errorf("path store: %w", err)
	}
	defer pathStore.Close()
	// DPR-361: route the stdio transport's path reads through the installed
	// tenancy router, as the serving process does (attachSiloIsolation).
	// Without it a siloed or hybrid tenant's path reads went to the pooled
	// database, where its rows never are, and a quarantined tenant's reads
	// were not refused at the routing layer (D-62).
	routeMCPPathReads(pathStore)
	// DPR-285: the stdio transport serves the same tenant path reads as the
	// HTTP listener, so they run as the policy-bound reader login too.
	if err := scopeMCPPathReads(cfg, log, pathAuth, pathStore); err != nil {
		return err
	}

	// remediation is nil on the lightweight stdio transport: the propose tool
	// is inert here (the full proposal workflow rides the HTTP transport wired
	// through attachEE). A core file can never import ee/.
	sources, closeSources, err := buildMCPFlowSources(cfg, log, db, pathStore)
	if err != nil {
		return err
	}
	defer closeSources()
	runtime := newMCPStdioRuntime(cfg, log, db, pathStore, sources)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("mcp stdio session", "tenant", p.TenantID, "user", p.UserID)
	return runtime.server.ServeAuthenticatedStdio(ctx, os.Stdin, os.Stdout, p, func(ctx context.Context) (*auth.Principal, error) {
		return authenticator.Authenticate(ctx, token)
	})
}

// routeMCPPathReads routes a ClickHouse path store through the process
// tenancy router (siloed/hybrid database, residency plane, quarantine). A
// memory store is process-local and has nothing to route.
func routeMCPPathReads(store pathstore.Store) {
	ch, ok := store.(*pathstore.ClickHouse)
	if !ok {
		return
	}
	ch.WithRouter(func(ctx context.Context, tenantID string) (pathstore.Target, error) {
		t, err := tenancy.CurrentRouter().TargetsFor(ctx, tenantID)
		if err != nil {
			return pathstore.Target{}, err
		}
		return pathstore.Target{BaseURL: t.CHBaseURL, Database: t.CHDatabase}, nil
	})
}

// scopeMCPPathReads attaches the reader lane and its boot proof to the stdio
// transport's path store, exactly as buildServeStores does (DPR-285).
func scopeMCPPathReads(cfg *config.Config, log *slog.Logger, control *crypto.BasicAuthClientFactory, store pathstore.Store) error {
	readerAuth, err := clickHouseReaderFactory(cfg, control)
	if err != nil {
		return fmt.Errorf("mcp path store reader credentials: %w", err)
	}
	return installCHReaderPolicy(chReaderSpec{scopingOn: cfg.PathCHTenantScoping, readerUser: cfg.PathCHReaderUser,
		storeURL: cfg.PathStoreURL, plane: "pathstore", finding: "TENANT-004", readerAuth: readerAuth}, log,
		func(reader *http.Client) (chReaderLane, bool) {
			ch, ok := store.(*pathstore.ClickHouse)
			if !ok {
				return nil, false
			}
			return ch.WithTenantScoping(true).WithReader(reader), true
		})
}

// runMCPToken mints an MCP bearer token for a user and prints it once to stdout.
func runMCPToken(log *slog.Logger, db *store.DB, args []string) error {
	fs := flag.NewFlagSet("mcp-token", flag.ContinueOnError)
	tenant := fs.String("tenant", tenancy.DefaultTenantID.String(), "tenant id")
	user := fs.String("user", "", "user id (uuid) the token acts as (required)")
	name := fs.String("name", "mcp", "a label for the token")
	// INV-03/RT-02: mandatory, bounded expiry and an optional scope subset.
	expiresDays := fs.Int("expires-days", 90, "token lifetime in days (0 = never expires; discouraged)")
	scope := fs.String("scope", "", "optional permission subset: 'read' for read-only, or a comma-separated list of permission keys (empty = full RBAC of the user)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *user == "" {
		return fmt.Errorf("mcp-token: --user <uuid> is required")
	}
	token, err := auth.RandomToken()
	if err != nil {
		return err
	}
	var expiresAt time.Time
	if *expiresDays > 0 {
		expiresAt = time.Now().Add(time.Duration(*expiresDays) * 24 * time.Hour)
	}
	scopes := parseScopeList(*scope)
	ctx := context.Background()
	var id string
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(*tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		var createErr error
		id, createErr = store.NewMCPTokens(db.Pool()).CreateWithLifetimeScoped(ctx, sc, *user, *name, crypto.Hash([]byte(token)), expiresAt, scopes)
		if createErr != nil {
			return fmt.Errorf("create token: %w", createErr)
		}
		// AUD-09: both receipts and the live credential commit together.
		return auditCredentialInTenantTx(ctx, sc, "mcp.token_create", id, map[string]any{"user": *user, "name": *name, "scopes": scopes, "expires_days": *expiresDays})
	}); err != nil {
		return err
	}
	log.Info("created mcp token", "id", id, "tenant", *tenant, "user", *user, "name", *name, "scopes", scopes, "expires_days", *expiresDays)
	fmt.Println(token) // the secret is shown once
	return nil
}

// parseScopeList splits a --scope flag into token scopes ("read" or a
// comma-separated permission-key list); empty means full RBAC.
func parseScopeList(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// serveMCPHTTP runs the MCP HTTP transport (TLS, bearer-authenticated) until the
// context is canceled, then drains.
func serveMCPHTTP(ctx context.Context, addr string, tlsCfg *tls.Config, h http.Handler, log *slog.Logger) error {
	srv := &http.Server{
		Addr:         addr,
		Handler:      h,
		TLSConfig:    tlsCfg,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		log.Info("mcp http listening", "addr", addr)
		err := srv.ListenAndServeTLS("", "")
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}
