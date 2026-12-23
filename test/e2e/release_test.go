// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package e2e

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// release is a running release image on production-shaped stores, with two
// tenants, an administrator in each and the real identity provider they sign in
// through.
type release struct {
	root, work, project, network          string
	tlsDir, serverCA, baseEnv             string
	apiBase                               string
	apiPort, agentPort, mcpPort, promPort string
	ctl                                   *controlImage
	stack                                 composeStack
	secrets                               storeSecrets
	env, dex                              map[string]string
	signInCAs                             []string
	password                              string
	egress                                *egressWatch
	anon                                  api

	// running fails the test once the control plane has stopped.
	running func()
	// cli runs a probectl-control subcommand in the release image.
	cli          func(args ...string) string
	cliWithInput func(input string, args ...string) string
}

// signIn is one person's real session in a tenant, with a token of these scopes.
func (r *release) signIn(t *testing.T, tenant, email string, scopes []string) releaseSession {
	t.Helper()
	return ssoSignInSession(t, r.apiBase, r.signInCAs, tenant, email, r.password, scopes)
}

func (r *release) as(t *testing.T, tenant, email string, scopes []string) api {
	t.Helper()
	return api{base: r.apiBase, client: r.anon.client, token: r.signIn(t, tenant, email, scopes).Token}
}

// bootRelease starts everything and returns once the control plane is ready.
func bootRelease(t *testing.T) *release {
	t.Helper()
	root := repoRoot(t)
	// The work directory is bind-mounted into the control containers; resolve
	// symlinks (macOS /var → /private/var) so the daemon sees a real path.
	work, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prefix := envOr("PROBECTL_E2E_NAME_PREFIX", "probectl-qa-beta-e2e")
	project := fmt.Sprintf("%s-%d-%d", prefix, os.Getpid(), time.Now().UnixNano())
	network := project + "-network"

	// ── the release image, and its certgen ──────────────────────────────
	ctl := &controlImage{image: releaseImage(t, root, project), network: network, work: work, project: project}
	tlsDir := mkdir(t, work, "tls")
	ctl.oneShot(t, "none", nil, []string{"PROBECTL_CERT_HOSTS=localhost,127.0.0.1,postgres,kafka,clickhouse,prometheus,control,registry"},
		"gen-cert", ctl.path(t, tlsDir))
	serverCA := filepath.Join(tlsDir, "ca.crt")

	// ── stack up ────────────────────────────────────────────────────────
	// A unique Compose project gives this run empty, disposable volumes and its
	// own network, never the developer's probectl-dev project. Every backing
	// service serves TLS from the certgen bundle (composeOverride).
	pgPort, kafkaPort, promPort := freeTCPPort(t), freeTCPPort(t), freeTCPPort(t)
	promConfig := filepath.Join(work, "prometheus.yml")
	writeFile(t, promConfig, "global:\n  scrape_interval: 15s\nscrape_configs: []\n")
	// No secret is present in this config. The service runs as 65534, while
	// private TLS/auth material is installed in its separate owned volume.
	if err := os.Chmod(promConfig, 0o644); err != nil {
		t.Fatal("make the nonsecret scrape-free Prometheus config readable")
	}
	secrets := newStoreSecrets(t)
	stack := composeStack{project: project, env: append([]string{
		"PROBECTL_ISOLATED_NETWORK=" + network,
		"PROBECTL_DEV_POSTGRES_PORT=" + pgPort,
		"PROBECTL_DEV_KAFKA_PORT=" + kafkaPort,
		"PROBECTL_DEV_PROMETHEUS_PORT=" + promPort,
		"PROBECTL_E2E_PROMETHEUS_CONFIG=" + promConfig,
		"PROBECTL_E2E_TLS_DIR=" + tlsDir,
	}, secrets.composeEnv()...)}
	overrideFile := filepath.Join(work, "e2e-override.yml")
	writeFile(t, overrideFile, composeOverride)
	stack.files = []string{filepath.Join(root, composeF), filepath.Join(root, composeIsoF), overrideFile}
	t.Cleanup(func() {
		cmd := exec.Command("docker", stack.args("down", "-v", "--remove-orphans")...)
		cmd.Env = append(os.Environ(), stack.env...)
		_ = cmd.Run()
	})
	runCmd(t, root, stack.env, "docker", stack.args("up", "-d", "--wait", "postgres", "kafka", "clickhouse", "prometheus")...)
	provisionClickHouseLogins(t, root, stack)
	createKafkaTopics(t, root, stack,
		"probectl."+laneA+".ebpf.flows",
		"probectl."+laneB+".ebpf.flows",
		"probectl."+laneA+".network.results",
		"probectl."+laneB+".network.results",
		"probectl."+laneA+".flow.events",
		"probectl."+laneB+".flow.events",
		"probectl."+laneA+".flow.ingest-quality",
		"probectl."+laneB+".flow.ingest-quality",
	)

	// ── the real IdP, on the stack's network ────────────────────────────
	apiPort, agentPort, mcpPort := freeTCPPort(t), freeTCPPort(t), freeTCPPort(t)
	apiBase := "https://localhost:" + apiPort
	dexDir := mkdir(t, work, "dex")
	dex := startDex(t, root, dexDir, network, project+"-dex", apiBase+"/auth/callback")

	// ── control-plane configuration: the production auth mode ───────────
	// TEN-01: serve as the least-privilege login, migrate as the owner; both
	// over TLS with chain + hostname verification against the certgen CA.
	pgTLS := "@postgres:5432/probectl?sslmode=verify-full&sslrootcert=" + ctl.path(t, serverCA)
	state := mkdir(t, work, "state")
	wormDir := mkdir(t, work, "audit-worm")
	base := map[string]string{
		"PROBECTL_DATABASE_URL":               "postgres://probectl_runtime:" + e2eRuntimePassword + pgTLS,
		"PROBECTL_MIGRATE_DATABASE_URL":       "postgres://probectl:probectl" + pgTLS,
		"PROBECTL_HTTP_ADDR":                  ":" + apiListen,
		"PROBECTL_TLS_CERT_FILE":              ctl.path(t, filepath.Join(tlsDir, "tls.crt")),
		"PROBECTL_TLS_KEY_FILE":               ctl.path(t, filepath.Join(tlsDir, "tls.key")),
		"PROBECTL_HSTS_ENABLED":               "true",
		"PROBECTL_AUTH_MODE":                  "session",
		"PROBECTL_SESSION_HMAC_KEY":           randomHex(t, 32),
		"PROBECTL_OIDC_ISSUER":                dex["PROBECTL_TEST_DEX_ISSUER"],
		"PROBECTL_OIDC_CLIENT_ID":             dex["PROBECTL_TEST_DEX_CLIENT_ID"],
		"PROBECTL_OIDC_CLIENT_SECRET":         dex["PROBECTL_TEST_DEX_CLIENT_SECRET"],
		"PROBECTL_OIDC_REDIRECT_URL":          dex["PROBECTL_TEST_DEX_REDIRECT_URL"],
		"PROBECTL_OIDC_CA_FILE":               ctl.path(t, filepath.Join(dexDir, "ca.crt")),
		"PROBECTL_ENVELOPE_KEY_FILE":          ctl.path(t, filepath.Join(state, "envelope.key")),
		"PROBECTL_REQUIRE_AT_REST_ENCRYPTION": "true",
		"PROBECTL_OBJECTSTORE_DIR":            ctl.path(t, filepath.Join(state, "objects")),
		"PROBECTL_EVIDENCE_SIGNING_KEY_FILE":  ctl.path(t, filepath.Join(state, "evidence-signing-ed25519.pem")),
		"PROBECTL_TESTSYNC_SIGNING_KEY_FILE":  ctl.path(t, filepath.Join(state, "testsync-signing-ed25519.pem")),
		"PROBECTL_AUDIT_WORM_DIR":             ctl.path(t, wormDir),
		"PROBECTL_WORM_SIGNING_KEY_FILE":      ctl.path(t, filepath.Join(wormDir, "signing-key.pem")),
		"PROBECTL_IR_PUBLIC_KEY_DIR":          ctl.path(t, mkdir(t, work, "ir-public")),
		"PROBECTL_INGEST_STRICT_TENANT_LANES": "true",
		"PROBECTL_LOG_FORMAT":                 "json",
	}
	for k, v := range storeEnv(t, ctl, state, serverCA, secrets) {
		base[k] = v
	}
	if fipsOnly() {
		base["GODEBUG"] = "fips140=only"
	}
	baseEnv := writeEnvFile(t, filepath.Join(work, "control.env"), base)
	cli := func(args ...string) string {
		t.Helper()
		return ctl.oneShot(t, network, []string{baseEnv}, nil, args...)
	}
	cliWithInput := func(input string, args ...string) string {
		t.Helper()
		return ctl.oneShotWithInput(t, network, []string{baseEnv}, input, args...)
	}

	// ── schema, logins, tenants, people, agent CA ───────────────────────
	cli("migrate")
	provisionRuntimeLogin(t, root, stack)
	seedE2ETenants(t, root, stack)
	for _, admin := range []struct{ tenant, email string }{{tenantA, adminA}, {tenantB, adminB}} {
		if out := cli("bootstrap-admin", "-tenant", admin.tenant, "-email", admin.email); !strings.Contains(out, admin.email) {
			t.Fatalf("bootstrap-admin %s in %s:\n%s", admin.email, admin.tenant, out)
		}
	}
	// DPR-121: the agent CA root key goes to a file, never to stdout.
	cli("agent-ca", "init", "-key-out", ctl.path(t, filepath.Join(work, "agent-ca-root.key")))
	agentCABundle := filepath.Join(work, "agent-ca.crt")
	cli("agent-ca", "export", ctl.path(t, agentCABundle))

	// ── serve ───────────────────────────────────────────────────────────
	serveEnv := writeEnvFile(t, filepath.Join(work, "serve.env"), map[string]string{
		"PROBECTL_AGENT_GRPC_ADDR":     ":" + agentListen,
		"PROBECTL_AGENT_TLS_CERT_FILE": base["PROBECTL_TLS_CERT_FILE"],
		"PROBECTL_AGENT_TLS_KEY_FILE":  base["PROBECTL_TLS_KEY_FILE"],
		"PROBECTL_AGENT_TLS_CA_FILE":   ctl.path(t, agentCABundle),
		"PROBECTL_MCP_HTTP_ADDR":       ":9444",
		"PROBECTL_MCP_TLS_CERT_FILE":   base["PROBECTL_TLS_CERT_FILE"],
		"PROBECTL_MCP_TLS_KEY_FILE":    base["PROBECTL_TLS_KEY_FILE"],
	})
	controlRunning, controlEgress := ctl.serve(t, []string{baseEnv, serveEnv},
		"127.0.0.1:"+apiPort+":"+apiListen, "127.0.0.1:"+agentPort+":"+agentListen, "127.0.0.1:"+mcpPort+":9444")
	anon := api{base: apiBase, client: newHTTPS(t, nil, serverCA)}
	waitFor(t, "control plane /readyz", 120*time.Second, func() bool {
		controlRunning()
		code, _ := anon.doQuiet(http.MethodGet, "/readyz")
		return code == http.StatusOK
	})
	return &release{
		root: root, work: work, project: project, network: network,
		tlsDir: tlsDir, serverCA: serverCA, baseEnv: baseEnv, apiBase: apiBase,
		apiPort: apiPort, agentPort: agentPort, mcpPort: mcpPort, promPort: promPort,
		ctl: ctl, stack: stack, secrets: secrets, env: base, dex: dex,
		signInCAs: []string{serverCA, filepath.Join(dexDir, "ca.crt")}, password: dex["PROBECTL_TEST_DEX_PASSWORD"],
		egress: controlEgress, anon: anon, running: controlRunning, cli: cli, cliWithInput: cliWithInput,
	}
}
