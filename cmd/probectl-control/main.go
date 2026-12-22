// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Command probectl-control is the probectl control-plane API server.
//
// Subcommands:
//
//	probectl-control [serve]              run the stateless HTTP API server (default)
//	probectl-control migrate              apply database migrations and exit
//	probectl-control audit-retention      prune audit rows using the separate maintenance login
//	probectl-control audit-retention-check verify the worker heartbeat and exit
//	probectl-control audit-key-init       initialize the durable Compose WORM signing key
//	probectl-control gen-cert             write/preserve a self-signed TLS cert (HTTPS quickstart)
//	probectl-control stage-binary         copy this binary into a shared deployment volume
//	probectl-control agent-ca             init/export the agent-enrollment CA
//	probectl-control enroll-token         mint a one-time agent join token
//	probectl-control revoke-enroll-token  void an unredeemed join token early
//	probectl-control register-collector   register a bus-publishing collector (eBPF/flow/device)
//	probectl-control revoke-agent         revoke an enrolled agent's identity
//	probectl-control mcp-stdio            serve MCP over stdio (local AI clients)
//	probectl-control mcp-token            mint an MCP access token
//	probectl-control scim-token           mint a SCIM provisioning token
//	probectl-control support-bundle       write a redacted diagnostics bundle
//	probectl-control backup-seal          encrypt a backup container
//	probectl-control backup-open          decrypt a backup container for restore
//	probectl-control backup-rewrap        re-encrypt a backup container under the active KEK
//	probectl-control backup-control-state seal the control-state key material (evidence key, KEK id, agent CA) for restore
//	probectl-control restore-control-state write a sealed control-state artifact onto a fresh host before boot
//	probectl-control envelope-rewrap      rewrap live deployment-envelope secrets
//	probectl-control preflight            validate config/connectivity and exit
//	probectl-control bgp-analyzer         run the optional Python analyzer bridge
//	probectl-control testsync public-key  print the test-bundle public key agents verify with
//	probectl-control version              print build metadata and exit
//
// Configuration is read from PROBECTL_-prefixed environment variables
// (see docs/configuration.md).
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/migrate"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/threat"
	"github.com/ctlplne/probectl/internal/version"
	"github.com/ctlplne/probectl/migrations"
)

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	if err := run(cmd); err != nil {
		// Last-resort CLI error reporting (the structured logger may not exist
		// yet, e.g. on a config-load failure).
		fmt.Fprintln(os.Stderr, "probectl-control:", err)
		os.Exit(1)
	}
}

func run(cmd string) error {
	// Refuse an argv join token before loading configuration, secrets or the
	// database; those setup steps can otherwise keep it visible in ps longer.
	if cmd == "register-collector" {
		if err := refuseCollectorTokenArg(os.Args[2:]); err != nil {
			return err
		}
	}
	// S-EE1/guardrail 3: every control-plane command that can touch crypto
	// material runs the shared POST before early subcommands (gen-cert,
	// backup-*) or the configured serve path can load keys/secrets. Version is
	// the lone metadata-only escape hatch.
	if cmd != "version" && cmd != "-version" && cmd != "--version" {
		if err := crypto.RunPowerOnSelfTest(nil); err != nil {
			return err
		}
	}
	// CODE-001: the no-DB subcommands (version/gen-cert/stage-binary/
	// support-bundle/preflight/backup-*) dispatch first; serve + the configured-path subcommands fall
	// through to the wiring below. Behavior is identical — this is mechanical
	// extraction of the leading dispatch switch off run()'s spine.
	if handled, err := dispatchEarlyCommand(cmd); handled {
		return err
	}

	// DPR-206: before the config is even read. A release binary has no dev-auth
	// code in it, and that answer does not depend on PROBECTL_DATABASE_URL or
	// anything else being set correctly.
	if err := refuseDevAuthOnReleaseBuild(os.Getenv); err != nil {
		return err
	}
	// The audit worker has its own narrow configuration and database password.
	// Dispatch before loading request-serving session/envelope secrets.
	if cmd == "audit-retention" || cmd == "audit-retention-check" {
		return runAuditMaintenanceCommand(cmd, os.Getenv)
	}
	cfg, err := loadCommandConfig(cmd, os.Getenv)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	// One-shot commands reserve stdout for their machine-readable output
	// (including one-time credentials); mcp-stdio reserves it for JSON-RPC.
	// Keep structured logs on stderr so captured tokens are never mixed with
	// startup or audit messages.
	logOut := os.Stdout
	if cmd != "serve" {
		logOut = os.Stderr
	}
	log := logging.New(logOut, cfg.LogLevel, cfg.LogFormat)
	slog.SetDefault(log)
	crypto.LogPowerOnSelfTestStatus(log)

	// RED-001/SEC-001: reject a request for dev auth before resolving any
	// unrelated secret backend or envelope key. Release binaries do not contain
	// the dev principal at all, so that authoritative refusal must be the first
	// startup answer; otherwise an operator is sent toward fixing a key that
	// cannot make the requested auth mode available.
	if err := validateDevAuthMode(cfg); err != nil {
		return err
	}

	// S41/SEC-002/S-T6: resolve secret-reference config and install the at-rest
	// envelope sealer (extracted to setupSecretsAndEnvelope — CODE-005).
	secretsResolver, envelopeGenerated, err := setupCommandSecrets(cmd, os.Args[1:], cfg)
	if err != nil {
		return err
	}
	defer secretsResolver.Close()
	if envelopeGenerated {
		log.Warn("GENERATED a new at-rest envelope key — back this file up like any key material; losing it makes sealed values unreadable",
			"key_file", cfg.EnvelopeKeyFile, "key_id", cfg.EnvelopeKeyID)
	}

	db, err := store.Open(context.Background(), cfg.DatabaseURL,
		cfg.DatabaseMaxConns, cfg.DatabaseMinConns, cfg.DatabaseConnTimeout)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()
	// Multi-region (S-EE2): an optional local read replica for read locality.
	// Empty PROBECTL_DATABASE_READ_URL = reads stay on the writer.
	if err := db.WithReadReplica(context.Background(), cfg.DatabaseReadURL,
		cfg.DatabaseMaxConns, cfg.DatabaseMinConns, cfg.DatabaseConnTimeout); err != nil {
		return err
	}

	// DPR-049: every active tenant owns a namespaced bus lane; the pooled
	// router answers lane questions from the tenant registry until (and
	// unless) the commercial silo router replaces it.
	tenancy.SetPooledNamespaceLister(store.NewTenants(db.Pool()).BusNamespaceTenants)

	// CODE-001: the DB-backed one-shot subcommands (migrate, mcp-*, agent-ca,
	// *-token, revoke-*, register-collector, replay-deadletter) dispatch here,
	// after the DB is open (so `defer db.Close()` above still fires). `serve`
	// falls through to the long wiring path below. Pure mechanical extraction.
	if handled, err := dispatchDBCommand(cmd, cfg, db, log, secretsResolver); handled {
		return err
	}

	if err := verifyServePosture(context.Background(), cfg, db, log); err != nil {
		return err
	}

	log.Info("starting probectl-control", "version", version.Get().Version, "config", cfg.LogValue())

	// Bus + per-plane stores (result bus, TSDB, ingest-batching writer, path,
	// otel, flow, ebpf) with their DB-level tenant reader scoping. Extracted to
	// buildServeStores (CODE-001): it returns the bundle plus ONE aggregate
	// closer that retires the long defer chain and closes everything on an early
	// error too.
	st, closeStores, err := buildServeStores(cfg, log)
	if err != nil {
		return err
	}
	defer closeStores()
	return runServe(cfg, db, log, st, secretsResolver)
}

// (WIRE-005: the bespoke loadServerTLS is gone — every probectl listener
// takes crypto.ServerTLSConfig, the ONE hardened policy: TLS 1.3 floor.)

func runMigrations(ctx context.Context, cfg *config.Config, db *store.DB, log *slog.Logger) error {
	pool := db.Pool()
	// TEN-01: migrations do CREATE ROLE / SCHEMA / EXTENSION, which the
	// least-privilege serve login (NOSUPERUSER NOBYPASSRLS) lacks. When a
	// separate privileged DSN is configured, run them on their own pool so the
	// serve path never needs those rights.
	if strings.TrimSpace(cfg.MigrateDatabaseURL) != "" {
		mdb, err := store.Open(ctx, cfg.MigrateDatabaseURL, 2, 0, cfg.DatabaseConnTimeout)
		if err != nil {
			return fmt.Errorf("open migrate database (PROBECTL_MIGRATE_DATABASE_URL): %w", err)
		}
		defer mdb.Close()
		pool = mdb.Pool()
		log.Info("running migrations with the privileged migrate DSN")
	}
	applied, err := migrate.New(migrations.FS, log).Apply(ctx, pool)
	if err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	if len(applied) == 0 {
		log.Info("database schema already up to date")
	} else {
		log.Info("migrations applied", "count", len(applied), "versions", applied)
	}
	return nil
}

// intelSourceOrNil adapts the optional IOC store to the engine's seam: a nil
// *IOCStore must become a nil INTERFACE (not a typed-nil) so the engine's
// nil checks behave.
func intelSourceOrNil(s *opendata.IOCStore) threat.IntelSource {
	if s == nil {
		return nil
	}
	return s
}

// loopbackOnly reports whether addr binds exclusively to a loopback
// interface. An empty host (":8080") or a wildcard (0.0.0.0 / ::) binds every
// interface and is NOT loopback — dev auth refuses it (RED-001).
func loopbackOnly(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
