// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/mail"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/control"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// quickstart (blind test G8) takes one existing PostgreSQL and this one binary
// to a control plane that starts, with no Docker, Kubernetes, source checkout,
// psql or openssl. It does what the control plane's safety checks require, in
// order, and keeps whatever already exists so it can be run again:
//
//  1. a private directory with a session key and a random runtime database
//     password; the envelope key (secrets at rest are sealed) and the
//     test-sync signing key are generated there on first use;
//  2. the schema, applied as the database owner;
//  3. the least-privilege runtime login the server serves as;
//  4. the agent CA, a self-signed HTTPS certificate and the agent trust bundle;
//  5. the first administrator and an API token for the CLI;
//  6. a one-time join token and an agent configuration that enrolls itself;
//  7. control.env, the settings to start the server with.
//
// It never weakens a check: a release binary serves with real sessions (sign
// in through a deployment or tenant OIDC provider, or use the API token), and
// only a from-source dev build (make build-devauth) uses loopback dev sign-in.

type quickstartOptions struct {
	ownerURL      string
	dir           string
	httpPort      int
	agentPort     int
	adminEmail    string
	oidcIssuer    string
	oidcClientID  string
	oidcSecretRef string
	devAuth       bool
}

// quickstartRunner runs one of this binary's own subcommands with env and
// returns its standard output; a seam for tests.
type quickstartRunner func(ctx context.Context, env []string, args ...string) (string, error)

var (
	quickstartUserRE  = regexp.MustCompile(`\(user ([0-9a-fA-F-]{36})`)
	quickstartTokenRE = regexp.MustCompile(`(?m)^\s+(pjt_[A-Za-z0-9_-]+)\s*$`)
)

func runQuickstart(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("quickstart", flag.ContinueOnError)
	o := quickstartOptions{devAuth: control.DevModeAvailable()}
	fs.StringVar(&o.ownerURL, "database-url", os.Getenv("PROBECTL_QUICKSTART_DATABASE_URL"),
		"an existing PostgreSQL as its owner (postgres://owner:password@host:5432/db); also PROBECTL_QUICKSTART_DATABASE_URL")
	fs.StringVar(&o.dir, "dir", "probectl-quickstart", "where to keep keys, certificates and settings (created 0700)")
	fs.IntVar(&o.httpPort, "http-port", 8443, "HTTPS port for the UI, API and agent enrollment (loopback)")
	fs.IntVar(&o.agentPort, "agent-port", 9443, "mTLS port agents report on (loopback)")
	fs.StringVar(&o.adminEmail, "admin-email", "admin@probectl.local", "the first administrator's sign-in email")
	fs.StringVar(&o.oidcIssuer, "oidc-issuer", "", "optional: your OIDC provider's HTTPS issuer, for UI sign-in on a release binary")
	fs.StringVar(&o.oidcClientID, "oidc-client-id", "", "optional: OIDC client id (with -oidc-issuer)")
	fs.StringVar(&o.oidcSecretRef, "oidc-client-secret", "", "optional: OIDC client secret reference, e.g. file:/path (with -oidc-issuer)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("quickstart: locate this binary: %w", err)
	}
	return quickstart(context.Background(), o, execRunner(exe), provisionRuntimeLogin, stdout)
}

func execRunner(exe string) quickstartRunner {
	return func(ctx context.Context, env []string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, exe, args...) //nolint:gosec // this binary, fixed subcommands
		cmd.Env = env
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		if err := cmd.Run(); err != nil {
			return out.String(), fmt.Errorf("%s: %w: %s", args[0], err, strings.TrimSpace(errOut.String()))
		}
		return out.String(), nil
	}
}

func (o quickstartOptions) validate() (*url.URL, error) {
	owner, err := url.Parse(strings.TrimSpace(o.ownerURL))
	if err != nil || (owner.Scheme != "postgres" && owner.Scheme != "postgresql") || owner.User == nil || owner.Host == "" {
		return nil, errors.New("quickstart: -database-url must be postgres://owner:password@host:port/db (the database owner; credentials are not echoed)")
	}
	if _, err := mail.ParseAddress(o.adminEmail); err != nil {
		return nil, errors.New("quickstart: -admin-email must be an email address")
	}
	for _, p := range []int{o.httpPort, o.agentPort} {
		if p < 1 || p > 65535 {
			return nil, errors.New("quickstart: ports must be between 1 and 65535")
		}
	}
	oidc := []string{o.oidcIssuer, o.oidcClientID, o.oidcSecretRef}
	set := 0
	for _, v := range oidc {
		if v != "" {
			set++
		}
	}
	if set != 0 && set != len(oidc) {
		return nil, errors.New("quickstart: -oidc-issuer, -oidc-client-id and -oidc-client-secret go together")
	}
	if o.oidcIssuer != "" && !strings.HasPrefix(o.oidcIssuer, "https://") {
		return nil, errors.New("quickstart: -oidc-issuer must be an HTTPS URL")
	}
	return owner, nil
}

// secretFile returns the hex secret stored at path, creating it (0600) with n
// random bytes when absent, so a rerun keeps the same value.
func secretFile(path string, n int) (string, error) {
	if raw, err := os.ReadFile(path); err == nil {
		v := strings.TrimSpace(string(raw))
		if b, derr := hex.DecodeString(v); derr == nil && len(b) == n {
			return v, nil
		}
		return "", fmt.Errorf("quickstart: %s exists but is not %d hex bytes; move it aside to regenerate", path, n)
	}
	b, err := crypto.Random(n)
	if err != nil {
		return "", err
	}
	v := hex.EncodeToString(b)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(v + "\n"); err != nil {
		_ = f.Close()
		return "", err
	}
	return v, f.Close()
}

// quickstartEnv is the control plane's settings for this directory, as KEY=value.
func quickstartEnv(o quickstartOptions, dir, databaseURL, sessionKey string) map[string]string {
	env := map[string]string{
		"PROBECTL_HTTP_ADDR":                 "127.0.0.1:" + strconv.Itoa(o.httpPort),
		"PROBECTL_DATABASE_URL":              databaseURL,
		"PROBECTL_MIGRATE_ON_BOOT":           "false",
		"PROBECTL_ENVELOPE_KEY_FILE":         filepath.Join(dir, "envelope.key"),
		"PROBECTL_TLS_CERT_FILE":             filepath.Join(dir, "certs", "tls.crt"),
		"PROBECTL_TLS_KEY_FILE":              filepath.Join(dir, "certs", "tls.key"),
		"PROBECTL_AGENT_GRPC_ADDR":           "127.0.0.1:" + strconv.Itoa(o.agentPort),
		"PROBECTL_AGENT_TLS_CERT_FILE":       filepath.Join(dir, "certs", "tls.crt"),
		"PROBECTL_AGENT_TLS_KEY_FILE":        filepath.Join(dir, "certs", "tls.key"),
		"PROBECTL_AGENT_TLS_CA_FILE":         filepath.Join(dir, "certs", "agent-ca.crt"),
		"PROBECTL_TESTSYNC_SIGNING_KEY_FILE": filepath.Join(dir, "testsync-signing.pem"),
		// Evaluation: results live in memory until you point the stores at
		// ClickHouse and a bus (docs/configuration.md).
		"PROBECTL_ALLOW_VOLATILE": "i-understand-data-is-not-durable",
	}
	if o.devAuth && o.oidcIssuer == "" {
		env["PROBECTL_AUTH_MODE"] = "dev"
		env["PROBECTL_DEV_AUTH_ACK"] = "i-understand"
		return env
	}
	env["PROBECTL_AUTH_MODE"] = "session"
	env["PROBECTL_SESSION_HMAC_KEY"] = sessionKey
	if o.oidcIssuer != "" {
		env["PROBECTL_OIDC_ISSUER"] = o.oidcIssuer
		env["PROBECTL_OIDC_CLIENT_ID"] = o.oidcClientID
		env["PROBECTL_OIDC_CLIENT_SECRET"] = o.oidcSecretRef
		env["PROBECTL_OIDC_REDIRECT_URL"] = "https://127.0.0.1:" + strconv.Itoa(o.httpPort) + "/auth/callback"
	}
	return env
}

// processEnv is the inherited environment without any PROBECTL_ setting, plus env.
func processEnv(env map[string]string) []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "PROBECTL_") {
			out = append(out, kv)
		}
	}
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	return out
}

func writeEnvFile(path string, env map[string]string) error {
	keys := make([]string, 0, len(env))
	for k, v := range env {
		if strings.ContainsAny(v, "'\n") {
			return fmt.Errorf("quickstart: %s contains a quote or newline", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# Written by probectl-control quickstart. Source it, then run probectl-control serve.\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "export %s='%s'\n", k, env[k])
	}
	return os.WriteFile(path, []byte(b.String()), 0o600)
}

// provisionRuntimeLogin creates the least-privilege login the server serves
// as (NOSUPERUSER, NOBYPASSRLS), the same grants as provision-app-login.sql.
func provisionRuntimeLogin(ctx context.Context, ownerURL, password string) error {
	db, err := store.Open(ctx, ownerURL, 2, 0, 10*time.Second)
	if err != nil {
		return errors.New("quickstart: cannot reach PostgreSQL with -database-url")
	}
	defer db.Close()
	if _, err := db.Pool().Exec(ctx, `DO $$ BEGIN
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'probectl_runtime') THEN
			CREATE ROLE probectl_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
		END IF; END $$`); err != nil {
		return fmt.Errorf("quickstart: create the runtime login: %w", err)
	}
	var alter string
	if err := db.Pool().QueryRow(ctx, `SELECT format('ALTER ROLE probectl_runtime WITH PASSWORD %L', $1::text)`, password).Scan(&alter); err != nil {
		return err
	}
	for _, stmt := range []string{alter,
		`GRANT probectl_app TO probectl_runtime`,
		`GRANT probectl_provider TO probectl_runtime WITH INHERIT FALSE, SET TRUE`} {
		if _, err := db.Pool().Exec(ctx, stmt); err != nil {
			return errors.New("quickstart: grant the runtime login its roles (is -database-url the schema owner?)")
		}
	}
	return nil
}

func quickstart(ctx context.Context, o quickstartOptions, run quickstartRunner,
	provision func(ctx context.Context, ownerURL, password string) error, stdout io.Writer) error {
	owner, err := o.validate()
	if err != nil {
		return err
	}
	dir, err := filepath.Abs(o.dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o700); err != nil {
		return err
	}
	say := func(format string, a ...any) { fmt.Fprintf(stdout, "==> "+format+"\n", a...) }
	password, err := secretFile(filepath.Join(dir, "runtime-db-password"), 24)
	if err != nil {
		return err
	}
	sessionKey, err := secretFile(filepath.Join(dir, "session.key"), 32)
	if err != nil {
		return err
	}
	runtime := *owner
	runtime.User = url.UserPassword("probectl_runtime", password)
	env := quickstartEnv(o, dir, runtime.String(), sessionKey)
	ownerEnv := map[string]string{}
	for k, v := range env {
		ownerEnv[k] = v
	}
	ownerEnv["PROBECTL_DATABASE_URL"] = owner.String()

	say("applying the schema as the database owner")
	if _, err := run(ctx, processEnv(ownerEnv), "migrate"); err != nil {
		return err
	}
	say("creating the least-privilege runtime login (probectl_runtime)")
	if err := provision(ctx, owner.String(), password); err != nil {
		return err
	}
	say("initializing the agent CA (sealed with the envelope key)")
	rootKey := filepath.Join(dir, "agent-ca-root.key")
	caArgs := []string{"agent-ca", "init", "-if-missing", "-key-out", rootKey}
	if _, err := os.Stat(rootKey); err == nil {
		caArgs = []string{"agent-ca", "init", "-if-missing", "-print-key"}
	}
	if _, err := run(ctx, processEnv(ownerEnv), caArgs...); err != nil {
		return err
	}
	if _, err := run(ctx, processEnv(ownerEnv), "gen-cert", "--if-missing", filepath.Join(dir, "certs")); err != nil {
		return err
	}
	if _, err := run(ctx, processEnv(ownerEnv), "agent-ca", "export", filepath.Join(dir, "certs", "agent-ca.crt")); err != nil {
		return err
	}
	tenant := tenancy.DefaultTenantID.String()
	say("making %s the first administrator", o.adminEmail)
	out, err := run(ctx, processEnv(env), "bootstrap-admin", "-tenant", tenant, "-email", o.adminEmail)
	if err != nil {
		return err
	}
	tokenFile := filepath.Join(dir, "api-token")
	if _, err := os.Stat(tokenFile); errors.Is(err, os.ErrNotExist) {
		m := quickstartUserRE.FindStringSubmatch(out)
		if m == nil {
			return errors.New("quickstart: bootstrap-admin did not name the administrator's user id")
		}
		token, err := run(ctx, processEnv(env), "mcp-token", "-tenant", tenant, "-user", m[1], "-name", "quickstart-cli", "-expires-days", "30")
		if err != nil {
			return err
		}
		if err := os.WriteFile(tokenFile, []byte(strings.TrimSpace(token)+"\n"), 0o600); err != nil {
			return err
		}
	}
	joinFile := filepath.Join(dir, "agent-join-token")
	if _, err := os.Stat(joinFile); errors.Is(err, os.ErrNotExist) {
		join, err := run(ctx, processEnv(env), "enroll-token", "-tenant", tenant, "-name", "quickstart-agent", "-ttl", "24h")
		if err != nil {
			return err
		}
		m := quickstartTokenRE.FindStringSubmatch(join)
		if m == nil {
			return errors.New("quickstart: enroll-token did not print a join token")
		}
		if err := os.WriteFile(joinFile, []byte(m[1]+"\n"), 0o600); err != nil {
			return err
		}
	}
	if err := writeQuickstartAgentConfig(o, dir); err != nil {
		return err
	}
	envFile := filepath.Join(dir, "control.env")
	if err := writeEnvFile(envFile, env); err != nil {
		return err
	}
	say("ready")
	fmt.Fprintf(stdout, "    start the control plane:  . %s && probectl-control serve\n", envFile)
	fmt.Fprintf(stdout, "    start a local agent:      probectl-agent -config %s\n", filepath.Join(dir, "agent.yml"))
	fmt.Fprintf(stdout, "    CLI and API:              export PROBECTL_API_URL=https://127.0.0.1:%d PROBECTL_CA_FILE=%s PROBECTL_API_TOKEN=$(cat %s)\n",
		o.httpPort, filepath.Join(dir, "certs", "ca.crt"), tokenFile)
	switch {
	case env["PROBECTL_AUTH_MODE"] == "dev":
		fmt.Fprintf(stdout, "    UI:                       https://127.0.0.1:%d/ui/ (dev sign-in: this is a from-source dev build)\n", o.httpPort)
	case o.oidcIssuer != "":
		fmt.Fprintf(stdout, "    UI:                       https://127.0.0.1:%d/ui/ (sign in as %s through %s)\n", o.httpPort, o.adminEmail, o.oidcIssuer)
	default:
		fmt.Fprintf(stdout, "    UI:                       sign-in needs an OIDC provider: rerun with -oidc-issuer, or set one with probectl identity settings (docs/getting-started.md)\n")
	}
	fmt.Fprintf(stdout, "    root CA key (move it offline): %s\n", rootKey)
	return nil
}

func writeQuickstartAgentConfig(o quickstartOptions, dir string) error {
	path := filepath.Join(dir, "agent.yml")
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	server := "https://127.0.0.1:" + strconv.Itoa(o.httpPort)
	cfg := fmt.Sprintf(`# Written by probectl-control quickstart: a local agent that enrolls itself
# with the one-time join token on first start.
apiVersion: probectl.io/agent/v1
control_plane:
  grpc_addr: "127.0.0.1:%d"
tls:
  cert_file: %q
  key_file:  %q
  ca_file:   %q
  server_name: "localhost"
identity:
  server: %q
enroll:
  token_file: %q
agent:
  capabilities: ["http", "tcp", "dns", "tls"]
test_sync:
  allow_private_targets: true
buffer:
  dir: %q
`, o.agentPort,
		filepath.Join(dir, "agent", "cert.pem"), filepath.Join(dir, "agent", "key.pem"), filepath.Join(dir, "certs", "ca.crt"),
		server, filepath.Join(dir, "agent-join-token"), filepath.Join(dir, "agent", "buffer"))
	if err := os.MkdirAll(filepath.Join(dir, "agent", "buffer"), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(cfg), 0o600)
}
