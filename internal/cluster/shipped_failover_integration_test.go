// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package cluster_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// The failover receipt's PostgreSQL nodes are stock containers this test starts
// and removes itself, on the image the dev stack already pins.
const postgresPinFile = "deploy/compose/dev.yml"

var pinnedImageRe = regexp.MustCompile(`(?m)^\s*image:\s*(\S+@sha256:[0-9a-f]{64})\b`)

// pinnedPostgres is the digest-pinned PostgreSQL image of the dev stack.
func pinnedPostgres(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", postgresPinFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, match := range pinnedImageRe.FindAllStringSubmatch(string(raw), -1) {
		if strings.HasPrefix(match[1], "postgres:") {
			return match[1]
		}
	}
	t.Fatalf("%s pins no postgres image by digest", postgresPinFile)
	return ""
}

// pgLab owns the PostgreSQL containers and the network of the receipt.
type pgLab struct {
	t        *testing.T
	prefix   string
	network  string
	image    string
	password string // the superuser's, generated per run
	caFile   string
	certFile string
	keyFile  string
}

func newPGLab(t *testing.T, stamp string) *pgLab {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		testsupport.SkipOrFatal(t, "the failover receipt starts its PostgreSQL nodes with docker, which is not installed")
	}
	random, err := crypto.Random(12)
	if err != nil {
		t.Fatal(err)
	}
	l := &pgLab{t: t, prefix: "probectl-test-f33-" + stamp, image: pinnedPostgres(t), password: "pg-" + hex.EncodeToString(random)}
	ca, err := crypto.GenerateCA("probectl failover fixture", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := ca.IssueServerCert("localhost", []string{"localhost", "127.0.0.1"}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tlsDir := t.TempDir()
	l.caFile, l.certFile, l.keyFile = filepath.Join(tlsDir, "ca.crt"), filepath.Join(tlsDir, "server.crt"), filepath.Join(tlsDir, "server.key")
	for _, file := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{{l.caFile, ca.CertPEM(), 0o644}, {l.certFile, cert, 0o644}, {l.keyFile, key, 0o600}} {
		if err := os.WriteFile(file.path, file.data, file.mode); err != nil {
			t.Fatal(err)
		}
	}
	l.network = l.prefix + "-net"
	if _, err := l.try(time.Minute, "image", "inspect", l.image); err != nil {
		l.docker(10*time.Minute, "pull", "--quiet", l.image)
	}
	l.docker(time.Minute, "network", "create", l.network)
	t.Cleanup(func() { _, _ = l.try(time.Minute, "network", "rm", l.network) })
	return l
}

func (l *pgLab) try(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (l *pgLab) docker(timeout time.Duration, args ...string) string {
	l.t.Helper()
	out, err := l.try(timeout, args...)
	if err != nil {
		l.t.Fatalf("docker %s: %v\n%s", args[0], err, out)
	}
	return out
}

// pgNode is one PostgreSQL container, published on a fixed loopback port so a
// node that is killed and started again keeps its address.
type pgNode struct {
	lab        *pgLab
	role, name string
	addr       string // 127.0.0.1:<published port>
}

// run starts one detached node and removes it, with its data volume, when the
// test ends. The credential travels in an owner-only env file.
func (l *pgLab) run(role string, flags []string, command ...string) *pgNode {
	l.t.Helper()
	node := &pgNode{lab: l, role: role, name: l.prefix + "-" + role, addr: shipped.FreeAddr(l.t)}
	envFile := filepath.Join(l.t.TempDir(), role+".env")
	env := "POSTGRES_USER=probectl\nPOSTGRES_DB=probectl\nPOSTGRES_PASSWORD=" + l.password + "\nPGPASSWORD=" + l.password + "\n"
	if err := os.WriteFile(envFile, []byte(env), 0o600); err != nil {
		l.t.Fatal(err)
	}
	args := []string{"run", "--detach", "--pull=never", "--name", node.name, "--network", l.network,
		"--network-alias", role, "--publish", node.addr + ":5432", "--env-file", envFile}
	args = append(append(args, flags...), "--entrypoint", "/bin/bash", l.image,
		"-ec", `while [ ! -f /tmp/probectl-pg-tls.key ]; do sleep 0.1; done
chown postgres:postgres /tmp/probectl-pg-tls.key /tmp/probectl-pg-tls.crt
chmod 0600 /tmp/probectl-pg-tls.key
exec "$@"`, "probectl-tls-bootstrap")
	args = append(args, command...)
	l.t.Cleanup(func() {
		if l.t.Failed() {
			logs, _ := l.try(time.Minute, "logs", "--tail", "30", node.name)
			l.t.Logf("PostgreSQL %s log tail:\n%s", role, logs)
		}
		_, _ = l.try(time.Minute, "rm", "--force", "--volumes", node.name)
	})
	l.docker(2*time.Minute, args...)
	l.docker(time.Minute, "cp", l.certFile, node.name+":/tmp/probectl-pg-tls.crt")
	l.docker(time.Minute, "cp", l.keyFile, node.name+":/tmp/probectl-pg-tls.key")
	return node
}

// startPrimary boots a primary that accepts streaming replication from the
// lab network.
func (l *pgLab) startPrimary(role string) *pgNode {
	l.t.Helper()
	node := l.run(role, nil, "docker-entrypoint.sh", "postgres", "-c", "wal_level=replica", "-c", "max_wal_senders=8", "-c", "wal_keep_size=256MB",
		"-c", "ssl=on", "-c", "ssl_cert_file=/tmp/probectl-pg-tls.crt", "-c", "ssl_key_file=/tmp/probectl-pg-tls.key")
	node.awaitAccepting()
	node.exec("bash", "-ec", `echo "host replication probectl all scram-sha-256" >> "$PGDATA/pg_hba.conf"`)
	node.psql("postgres", "SELECT pg_reload_conf()")
	return node
}

// startStandby clones upstream with pg_basebackup and follows it by streaming
// replication, as deploy/compose/dr-drill.yml does.
func (l *pgLab) startStandby(role string, upstream *pgNode) *pgNode {
	l.t.Helper()
	script := `until pg_basebackup -h ` + upstream.role + ` -U probectl -D "$PGDATA" -R -X stream -c fast; do
  rm -rf "$PGDATA"/*; sleep 1
done
chown -R postgres:postgres "$PGDATA" && chmod 0700 "$PGDATA"
exec docker-entrypoint.sh postgres -c wal_keep_size=256MB -c ssl=on -c ssl_cert_file=/tmp/probectl-pg-tls.crt -c ssl_key_file=/tmp/probectl-pg-tls.key`
	node := l.run(role, nil, "bash", "-ec", script)
	node.awaitAccepting()
	if got := node.psql("postgres", "SELECT pg_is_in_recovery()"); got != "t" {
		l.t.Fatalf("%s is not a standby: pg_is_in_recovery() = %q", role, got)
	}
	shipped.Await(l.t, role+" streams from "+upstream.role, time.Minute, func() bool {
		out, err := upstream.tryPSQL("postgres", "SELECT count(*) FROM pg_stat_replication WHERE state = 'streaming'")
		return err == nil && out != "0"
	})
	return node
}

func (n *pgNode) exec(args ...string) string {
	n.lab.t.Helper()
	return n.lab.docker(time.Minute, append([]string{"exec", n.name}, args...)...)
}

// tryPSQL runs one statement as the superuser over the node's local socket: the
// DB operator's own tool, on the node itself.
func (n *pgNode) tryPSQL(database, statement string) (string, error) {
	return n.lab.try(time.Minute, "exec", n.name, "psql", "-U", "probectl", "-d", database, "-qAt", "-v", "ON_ERROR_STOP=1", "-c", statement)
}

func (n *pgNode) psql(database, statement string) string {
	n.lab.t.Helper()
	out, err := n.tryPSQL(database, statement)
	if err != nil {
		n.lab.t.Fatalf("psql on %s: %v\n%s", n.role, err, out)
	}
	return out
}

// awaitAccepting waits for the node's TCP listener: the image's first-boot
// initialization server listens on the local socket only.
func (n *pgNode) awaitAccepting() {
	n.lab.t.Helper()
	shipped.Await(n.lab.t, "PostgreSQL "+n.role+" accepts connections", 2*time.Minute, func() bool {
		_, err := n.lab.try(10*time.Second, "exec", n.name, "pg_isready", "-h", "127.0.0.1", "-U", "probectl", "-d", "postgres")
		return err == nil
	})
}

// writerEndpoint is the deployment's writer endpoint: the one address
// PROBECTL_DATABASE_URL names, which the operator re-points at the current
// primary (docs/runbooks/region-failover.md step 4). It forwards bytes and
// holds no PostgreSQL knowledge; re-pointing drops the connections to the
// previous node, as a moved virtual address does.
type writerEndpoint struct {
	listener net.Listener
	mu       sync.Mutex
	target   string
	live     map[net.Conn]struct{}
}

func startWriterEndpoint(t *testing.T, target string) *writerEndpoint {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := &writerEndpoint{listener: listener, target: target, live: map[net.Conn]struct{}{}}
	t.Cleanup(func() {
		_ = listener.Close()
		w.repoint("")
	})
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go w.forward(client)
		}
	}()
	return w
}

func (w *writerEndpoint) addr() string { return w.listener.Addr().String() }

func (w *writerEndpoint) forward(client net.Conn) {
	w.mu.Lock()
	target := w.target
	w.mu.Unlock()
	if target == "" {
		_ = client.Close()
		return
	}
	upstream, err := net.DialTimeout("tcp", target, 2*time.Second)
	if err != nil {
		_ = client.Close()
		return
	}
	w.mu.Lock()
	if w.target != target { // re-pointed while dialing
		w.mu.Unlock()
		_ = client.Close()
		_ = upstream.Close()
		return
	}
	w.live[client], w.live[upstream] = struct{}{}, struct{}{}
	w.mu.Unlock()
	done := func() {
		_ = client.Close()
		_ = upstream.Close()
		w.mu.Lock()
		delete(w.live, client)
		delete(w.live, upstream)
		w.mu.Unlock()
	}
	go func() { _, _ = io.Copy(upstream, client); done() }()
	_, _ = io.Copy(client, upstream)
	done()
}

// repoint moves the endpoint to target and drops every connection to the node
// it named before.
func (w *writerEndpoint) repoint(target string) {
	w.mu.Lock()
	w.target = target
	live := make([]net.Conn, 0, len(w.live))
	for conn := range w.live {
		live = append(live, conn)
	}
	w.mu.Unlock()
	for _, conn := range live {
		_ = conn.Close()
	}
}

// observedNode and observedReadiness are the /readyz cluster view.
type observedNode struct {
	Role         string `json:"role"`
	Epoch        int64  `json:"epoch"`
	WriterRegion string `json:"writer_region"`
	InRecovery   bool   `json:"in_recovery"`
}

type observedReadiness struct {
	Status  string `json:"status"`
	Cluster *struct {
		Topology struct {
			Region          string   `json:"region"`
			Regions         []string `json:"regions"`
			ReplicationMode string   `json:"replication_mode"`
		} `json:"topology"`
		Writer       observedNode  `json:"writer"`
		Reader       *observedNode `json:"reader"`
		WritesUsable bool          `json:"writes_usable"`
		WritesReason string        `json:"writes_reason"`
		HighestEpoch int64         `json:"highest_epoch"`
		PoolFenced   bool          `json:"pool_fenced"`
	} `json:"cluster"`
}

type observedTest struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type observedHealth struct {
	Status string `json:"status"`
	Checks []struct {
		Name    string `json:"name"`
		Status  string `json:"status"`
		Detail  string `json:"detail"`
		Finding *struct {
			Summary string `json:"summary"`
		} `json:"finding"`
	} `json:"checks"`
}

type observedError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// failoverRegion is one region's control plane.
type failoverRegion struct {
	name, base string
	stack      *shipped.Stack
	scrape     string // the /metrics scrape credential
}

// call sends one request to this region with a tenant session.
func (r failoverRegion) call(t *testing.T, cookie, method, path string, body any) (int, []byte, http.Header) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = strings.NewReader(string(raw))
	}
	req, err := http.NewRequestWithContext(context.Background(), method, r.base+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: cookie})
	}
	resp, err := r.stack.Client().Do(req)
	if err != nil {
		t.Fatalf("%s: %s %s: %v", r.name, method, path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, out, resp.Header
}

// readiness is the region's real readiness endpoint, with or without a session.
func (r failoverRegion) readiness(t *testing.T, cookie string) (int, observedReadiness) {
	t.Helper()
	code, raw, _ := r.call(t, cookie, http.MethodGet, "/readyz", nil)
	var out observedReadiness
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%s: /readyz answered %d with %q: %v", r.name, code, raw, err)
	}
	return code, out
}

var writesUsableGauge = regexp.MustCompile(`(?m)^probectl_cluster_writes_usable(?:\{[^}]*\})? (\S+)$`)

// writesUsableMetric scrapes the region's /metrics with the deployment's scrape
// credential, which needs no database, and returns the write-fence gauge.
func (r failoverRegion) writesUsableMetric(t *testing.T) string {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, r.base+"/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+r.scrape)
	resp, err := r.stack.Client().Do(req)
	if err != nil {
		t.Fatalf("%s: scrape /metrics: %v", r.name, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	match := writesUsableGauge.FindSubmatch(raw)
	if resp.StatusCode != http.StatusOK || match == nil {
		t.Fatalf("%s: /metrics answered %d without probectl_cluster_writes_usable", r.name, resp.StatusCode)
	}
	return string(match[1])
}

// cli runs the shipped CLI against this region with an API token.
func (r failoverRegion) cli(t *testing.T, token string, out any, args ...string) {
	t.Helper()
	r.stack.MustCLI(t, map[string]string{"PROBECTL_API_URL": r.base, "PROBECTL_API_TOKEN": token}, out, args...)
}

// tests lists the tenant's tests through this region's CLI.
func (r failoverRegion) tests(t *testing.T, token string) map[string]string {
	t.Helper()
	var listed []observedTest
	r.cli(t, token, &listed, "test", "list")
	byName := map[string]string{}
	for _, test := range listed {
		byName[test.Name] = test.ID
	}
	return byName
}

// clusterCheck is the cluster line of `probectl diagnostics status`.
func (r failoverRegion) clusterCheck(t *testing.T, token string) (status, finding string) {
	t.Helper()
	var health observedHealth
	r.cli(t, token, &health, "diagnostics", "status")
	for _, check := range health.Checks {
		if check.Name == "cluster" {
			if check.Finding != nil {
				finding = check.Finding.Summary
			}
			return check.Status, finding
		}
	}
	t.Fatalf("%s: diagnostics status carries no cluster check: %+v", r.name, health)
	return "", ""
}

// refusedWrite sends a test-creating write and requires the write fence's
// answer: a retryable 503 writer_unavailable whose reason contains because.
func (r failoverRegion) refusedWrite(t *testing.T, cookie, name, because string) {
	t.Helper()
	code, raw, header := r.call(t, cookie, http.MethodPost, "/v1/tests", testBody(name))
	var refusal observedError
	_ = json.Unmarshal(raw, &refusal)
	if code != http.StatusServiceUnavailable || refusal.Error.Code != "writer_unavailable" ||
		header.Get("Retry-After") == "" || !strings.Contains(refusal.Error.Message, because) {
		t.Fatalf("%s: a write while %s must be refused 503 writer_unavailable with Retry-After, got %d (Retry-After %q): %s",
			r.name, because, code, header.Get("Retry-After"), raw)
	}
}

// refuseEveryWrite writes through every region from the instant the writer
// endpoint moved to a node that must not be written to. Each write must be
// refused with a retryable 503, whatever the fence has learned so far (the
// first one can meet the connection the move just dropped); it returns once
// every region's fence refuses for the reason because.
func refuseEveryWrite(t *testing.T, regions []failoverRegion, cookie, prefix, stamp, because string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for attempt := 0; ; attempt++ {
		named := 0
		var last []byte
		for _, region := range regions {
			name := fmt.Sprintf("%s-%s-%d-%s", prefix, region.name, attempt, stamp)
			code, raw, header := region.call(t, cookie, http.MethodPost, "/v1/tests", testBody(name))
			var refusal observedError
			_ = json.Unmarshal(raw, &refusal)
			fenced := refusal.Error.Code == "writer_unavailable" && header.Get("Retry-After") != ""
			// The session lookup can meet the dropped connection before the
			// fence is asked: also a retryable refusal, and nothing written.
			if code != http.StatusServiceUnavailable || (!fenced && refusal.Error.Code != "unavailable") {
				t.Fatalf("%s acknowledged or mishandled a write that must be fenced (%s): %d %s", region.name, because, code, raw)
			}
			if strings.Contains(refusal.Error.Message, because) {
				named++
			}
			last = raw
		}
		if named == len(regions) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the regions kept refusing writes without naming the %s: %s", because, last)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func testBody(name string) map[string]any {
	return map[string]any{"name": name, "type": "http", "target": "https://example.com/health",
		"interval_seconds": 60, "timeout_seconds": 3, "enabled": false}
}

func (l *pgLab) verifiedDatabaseURL(address string) *url.URL {
	databaseURL := &url.URL{Scheme: "postgres", User: url.UserPassword("probectl", l.password),
		Host: address, Path: "/probectl"}
	query := databaseURL.Query()
	query.Set("sslmode", "verify-full")
	query.Set("sslrootcert", l.caFile)
	databaseURL.RawQuery = query.Encode()
	return databaseURL
}

func TestFailoverLabPostgresRequiresVerifiedTLS(t *testing.T) {
	lab := newPGLab(t, strconv.FormatInt(time.Now().UnixNano(), 36))
	primary := lab.startPrimary("primary")
	endpoint := startWriterEndpoint(t, primary.addr)
	dsn := lab.verifiedDatabaseURL(endpoint.addr())
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn.String())
	if err != nil {
		t.Fatal("verified PostgreSQL connection failed:", err)
	}
	defer conn.Close(context.Background())
	var ssl bool
	if err := conn.QueryRow(ctx, `SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()`).Scan(&ssl); err != nil || !ssl {
		t.Fatal("failover fixture did not negotiate TLS:", ssl, err)
	}
	untrusted, err := crypto.GenerateCA("untrusted failover fixture", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	untrustedFile := filepath.Join(t.TempDir(), "untrusted-ca.crt")
	if err := os.WriteFile(untrustedFile, untrusted.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	query := dsn.Query()
	query.Set("sslrootcert", untrustedFile)
	dsn.RawQuery = query.Encode()
	if _, err := pgx.Connect(ctx, dsn.String()); err == nil {
		t.Fatal("an untrusted PostgreSQL certificate was accepted")
	}
	standby := lab.startStandby("standby", primary)
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}
	// Repoint closes active TCP sessions. Close this verified TLS connection
	// first so an expected proxy teardown is not reported as a test failure.
	endpoint.repoint(standby.addr)
	standbyCtx, standbyCancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer standbyCancel()
	conn, err = pgx.Connect(standbyCtx, lab.verifiedDatabaseURL(endpoint.addr()).String())
	if err != nil {
		t.Fatal("verified standby connection failed:", err)
	}
	defer conn.Close(context.Background())
	if err := conn.QueryRow(standbyCtx, `SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()`).Scan(&ssl); err != nil || !ssl {
		t.Fatal("standby did not negotiate TLS:", ssl, err)
	}
}

// failoverTenant is one tenant with a browser session and a CLI token.
type failoverTenant struct {
	id, slug, cookie, token string
	pre                     observedTest // the test it created before the failover
}

// TestShippedRegionFailoverPromotesReplicaAndFencesStalePrimary follows
// docs/runbooks/region-failover.md on real services: a PostgreSQL primary and
// its streaming replica, the shipped control plane serving two regions through
// one writer endpoint, and two tenants.
//
//   - Both regions serve both tenants; each tenant's test is its own.
//   - The primary is killed. The region with no local replica turns not ready,
//     the region reading its replica stays ready, both refuse writes, and a
//     valid session is told to retry rather than to sign in again.
//   - The operator promotes the replica, stamps the promotion epoch with
//     cluster_promote and re-points the writer endpoint. Without a restart both
//     regions turn ready and writable, and each tenant's earlier test is served
//     to it alone.
//   - The old primary returns, still primary-role, and the endpoint flaps back
//     to it. Both regions refuse every write, fence their writer pool and say so
//     on /readyz, the CLI and the console; the stale node receives no row.
//   - The old region is re-cloned as a standby of the new primary. An endpoint
//     naming that standby is refused as a half-finished failover.
//   - Each tenant's audit chain verifies in both regions, from before the loss to after it.
func TestShippedRegionFailoverPromotesReplicaAndFencesStalePrimary(t *testing.T) {
	stamp := strconv.FormatInt(time.Now().UnixNano(), 36)
	lab := newPGLab(t, stamp)
	primary := lab.startPrimary("primary")
	replica := lab.startStandby("replica", primary)
	endpoint := startWriterEndpoint(t, primary.addr)

	// The whole deployment reaches PostgreSQL through the writer endpoint: the
	// stack creates its database, migrates and serves there.
	t.Setenv("PROBECTL_DATABASE_URL", lab.verifiedDatabaseURL(endpoint.addr()).String())
	scrape, err := crypto.Random(12)
	if err != nil {
		t.Fatal(err)
	}
	stack := shipped.Start(t, shipped.Options{Name: "failover", TenantBand: 3, Env: map[string]string{
		"PROBECTL_REGION":               "region-a",
		"PROBECTL_REGIONS":              "region-a,region-b",
		"PROBECTL_REPLICATION_MODE":     "async",
		"PROBECTL_METRICS_SCRAPE_TOKEN": "scrape-" + hex.EncodeToString(scrape),
	}})
	admin, err := url.Parse(stack.AdminDSN)
	if err != nil {
		t.Fatal(err)
	}
	database := strings.TrimPrefix(admin.Path, "/")

	// Region B is a second control plane of the same deployment whose local
	// database is the replica (PROBECTL_DATABASE_READ_URL).
	local, err := url.Parse(stack.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	local.Host = replica.addr
	regionA := failoverRegion{name: "region-a", base: stack.BaseURL, stack: stack, scrape: "scrape-" + hex.EncodeToString(scrape)}
	regionB := failoverRegion{name: "region-b", stack: stack, scrape: regionA.scrape}
	regionB.base = stack.StartPeer(t, "control-region-b", map[string]string{
		"PROBECTL_REGION":            "region-b",
		"PROBECTL_DATABASE_READ_URL": local.String(),
	})
	regions := []failoverRegion{regionA, regionB}

	operator := stack.OnboardOperator(t, "root@msp-failover.example")
	tenants := [2]*failoverTenant{}
	for i, email := range []string{"ada@acme.example", "bob@globex.example"} {
		tenant := &failoverTenant{slug: fmt.Sprintf("failover-%s-%d", stamp, i)}
		var created struct{ ID string }
		stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": operator}, &created, "provider", "create-tenant", "--body",
			fmt.Sprintf(`{"slug":%q,"name":%q,"isolation_model":"pooled"}`, tenant.slug, tenant.slug))
		tenant.id = created.ID
		tenant.cookie = stack.SignIn(t, tenant.id, email, tenant.slug)
		tenant.token = stack.APIToken(t, tenant.cookie, "tenant.read", "test.read", "test.write", "diagnostics.read", "audit.read")
		tenants[i] = tenant
	}
	A, B := tenants[0], tenants[1]

	// --- Healthy: both regions ready and writable on epoch 0 ------------------
	baseline := int64(-1)
	for _, region := range regions {
		shipped.Await(t, region.name+" reports usable writes", 30*time.Second, func() bool {
			code, ready := region.readiness(t, A.cookie)
			return code == http.StatusOK && ready.Cluster != nil && ready.Cluster.WritesUsable
		})
		_, ready := region.readiness(t, A.cookie)
		view := ready.Cluster
		if view.Topology.Region != region.name || len(view.Topology.Regions) != 2 || view.Topology.ReplicationMode != "async" ||
			view.Writer.Role != "writer" || view.PoolFenced {
			t.Fatalf("%s: healthy cluster view is wrong: %+v", region.name, view)
		}
		baseline = view.HighestEpoch
		if status, _ := region.clusterCheck(t, A.token); status != "ok" {
			t.Fatalf("%s: diagnostics status reports cluster %q while healthy", region.name, status)
		}
		if got := region.writesUsableMetric(t); got != "1" {
			t.Fatalf("%s: probectl_cluster_writes_usable = %s while healthy", region.name, got)
		}
	}
	_, ready := regionB.readiness(t, A.cookie)
	if ready.Cluster.Reader == nil || !ready.Cluster.Reader.InRecovery || ready.Cluster.Reader.Role != "reader" {
		t.Fatalf("region-b must see its local database as a standby: %+v", ready.Cluster.Reader)
	}
	if _, ready := regionA.readiness(t, A.cookie); ready.Cluster.Reader != nil {
		t.Fatalf("region-a has no local replica, yet reports one: %+v", ready.Cluster.Reader)
	}

	// Each tenant writes through a different region; both regions serve it.
	regionA.cli(t, A.token, &A.pre, "test", "create", "--name", "pre-failover-a-"+stamp, "--type", "http",
		"--target", "https://example.com/health", "--disabled")
	regionB.cli(t, B.token, &B.pre, "test", "create", "--name", "pre-failover-b-"+stamp, "--type", "http",
		"--target", "https://example.com/health", "--disabled")
	if A.pre.ID == "" || B.pre.ID == "" {
		t.Fatalf("the tenants' tests were not created: %+v %+v", A.pre, B.pre)
	}
	proveOwnership := func(when string) {
		t.Helper()
		for _, region := range regions {
			for i, tenant := range tenants {
				sibling := tenants[1-i]
				listed := region.tests(t, tenant.token)
				if listed[tenant.pre.Name] != tenant.pre.ID {
					t.Fatalf("%s, %s: tenant %s does not see its own test %q: %v", when, region.name, tenant.slug, tenant.pre.Name, listed)
				}
				if _, leaked := listed[sibling.pre.Name]; leaked {
					t.Fatalf("%s, %s: tenant %s lists its sibling's test: %v", when, region.name, tenant.slug, listed)
				}
				if code, raw, _ := region.call(t, tenant.cookie, http.MethodGet, "/v1/tests/"+sibling.pre.ID, nil); code != http.StatusNotFound {
					t.Fatalf("%s, %s: tenant %s read its sibling's test by id: %d %s", when, region.name, tenant.slug, code, raw)
				}
			}
		}
	}
	proveOwnership("before the failover")

	// Runbook step 1: the standby has replayed everything the primary committed.
	committed := primary.psql("postgres", "SELECT pg_current_wal_lsn()")
	shipped.Await(t, "the standby replayed the primary's last commit", 30*time.Second, func() bool {
		out, err := replica.tryPSQL("postgres", "SELECT pg_last_wal_replay_lsn() >= '"+committed+"'::pg_lsn")
		return err == nil && out == "t"
	})

	// --- Primary-region loss ---------------------------------------------------
	lost := time.Now()
	lab.docker(time.Minute, "kill", "--signal", "KILL", primary.name)
	shipped.Await(t, "region-a turns not ready", 30*time.Second, func() bool {
		code, ready := regionA.readiness(t, "")
		return code == http.StatusServiceUnavailable && ready.Status == "not_ready"
	})
	if code, ready := regionB.readiness(t, ""); code != http.StatusOK || ready.Status != "ready" {
		t.Fatalf("region-b reads its local replica and must stay ready during the loss: %d %+v", code, ready)
	}
	for _, region := range regions {
		region.refusedWrite(t, A.cookie, "during-loss-"+region.name+"-"+stamp, "writer endpoint unreachable")
		// Sessions are checked on the writer endpoint: a valid one is told to
		// retry, never to sign in again.
		for _, tenant := range tenants {
			code, raw, _ := region.call(t, tenant.cookie, http.MethodGet, "/v1/tests", nil)
			var refusal observedError
			_ = json.Unmarshal(raw, &refusal)
			if code != http.StatusServiceUnavailable || refusal.Error.Code != "unavailable" {
				t.Fatalf("%s: tenant %s's valid session during the loss must get a retryable 503: %d %s", region.name, tenant.slug, code, raw)
			}
		}
		shipped.Await(t, region.name+" exports paused writes", 30*time.Second, func() bool {
			return region.writesUsableMetric(t) == "0"
		})
	}

	// --- Runbook steps 2-4: promote, stamp the epoch, re-point -----------------
	if got := replica.psql("postgres", "SELECT pg_promote(true, 60)"); got != "t" {
		t.Fatalf("pg_promote on the standby = %q", got)
	}
	stamped := replica.psql(database, "SELECT cluster_promote('region-b', 'failover-operator')")
	if stamped != strconv.FormatInt(baseline+1, 10) {
		t.Fatalf("cluster_promote returned epoch %s, want %d", stamped, baseline+1)
	}
	endpoint.repoint(replica.addr)

	// --- Runbook step 5: verify, with no control-plane restart -----------------
	shipped.Await(t, "region-a turns ready again", 30*time.Second, func() bool {
		code, ready := regionA.readiness(t, "")
		return code == http.StatusOK && ready.Status == "ready"
	})
	for _, region := range regions {
		shipped.Await(t, region.name+" reports the promoted writer", 30*time.Second, func() bool {
			code, ready := region.readiness(t, A.cookie)
			return code == http.StatusOK && ready.Cluster != nil && ready.Cluster.WritesUsable
		})
		_, ready := region.readiness(t, A.cookie)
		view := ready.Cluster
		if view.Writer.Role != "writer" || view.Writer.WriterRegion != "region-b" || view.HighestEpoch != baseline+1 ||
			view.Writer.Epoch != baseline+1 || view.PoolFenced {
			t.Fatalf("%s: cluster view after the promotion is wrong: %+v", region.name, view)
		}
	}
	_, ready = regionB.readiness(t, A.cookie)
	if ready.Cluster.Reader == nil || ready.Cluster.Reader.InRecovery {
		t.Fatalf("region-b's local database was promoted, yet reads as a standby: %+v", ready.Cluster.Reader)
	}
	proveOwnership("after the failover")
	var post observedTest
	regionA.cli(t, A.token, &post, "test", "create", "--name", "post-failover-a-"+stamp, "--type", "http",
		"--target", "https://example.com/health", "--disabled")
	t.Logf("write recovery: %s from the primary's loss to the first acknowledged write on the promoted node",
		time.Since(lost).Round(time.Millisecond))
	if listed := regionB.tests(t, B.token); listed[post.Name] != "" {
		t.Fatalf("tenant %s lists its sibling's post-failover test: %v", B.slug, listed)
	}
	for _, region := range regions {
		if status, _ := region.clusterCheck(t, A.token); status != "ok" {
			t.Fatalf("%s: diagnostics status reports cluster %q after the failover", region.name, status)
		}
		shipped.Await(t, region.name+" exports usable writes", 30*time.Second, func() bool {
			return region.writesUsableMetric(t) == "1"
		})
	}

	// --- The old primary returns and the endpoint flaps back to it -------------
	lab.docker(time.Minute, "start", primary.name)
	primary.awaitAccepting()
	if got := primary.psql(database, "SELECT pg_is_in_recovery()::text || ' ' || writer_epoch FROM cluster_state WHERE id"); got != fmt.Sprintf("false %d", baseline) {
		t.Fatalf("the returned node must be a primary-role node on the superseded epoch %d, got %q", baseline, got)
	}
	staleRows := func() string {
		return primary.psql(database, "SELECT count(*) FROM tests WHERE name LIKE 'stale-%-"+stamp+"'")
	}
	endpoint.repoint(primary.addr)
	// Every write from the instant of the flap is refused: none is acknowledged
	// while the regions' periodic probe has yet to see the stale node.
	refuseEveryWrite(t, regions, A.cookie, "stale", stamp, "stale ex-primary")
	for _, region := range regions {
		shipped.Await(t, region.name+" reports the stale writer and its fenced pool", 30*time.Second, func() bool {
			_, ready := region.readiness(t, A.cookie)
			return ready.Cluster != nil && ready.Cluster.Writer.Role == "stale" && ready.Cluster.PoolFenced
		})
	}
	for _, region := range regions {
		region.refusedWrite(t, A.cookie, "stale-"+region.name+"-final-"+stamp, "stale ex-primary")
		code, ready := region.readiness(t, A.cookie)
		view := ready.Cluster
		if code != http.StatusOK || view.WritesUsable || view.Writer.Epoch != baseline || view.HighestEpoch != baseline+1 ||
			!strings.Contains(view.WritesReason, "stale ex-primary") {
			t.Fatalf("%s: /readyz must name the stale ex-primary: %d %+v", region.name, code, view)
		}
		status, finding := region.clusterCheck(t, A.token)
		if status != "degraded" || finding != "Control-plane writes are temporarily fenced" {
			t.Fatalf("%s: diagnostics status must report the fence, got %q / %q", region.name, status, finding)
		}
		if got := region.writesUsableMetric(t); got != "0" {
			t.Fatalf("%s: probectl_cluster_writes_usable = %s while fenced", region.name, got)
		}
	}
	// The console tells the tenant's administrator the same thing.
	testsupport.RenderUI(t, testsupport.RenderSpec{
		URL:            stack.BaseURL + "/ui/admin?section=operations",
		Cookies:        []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: A.cookie}},
		TrustCertFiles: stack.TrustCerts(), CAFile: stack.CAFile,
		Expect: []string{"Control-plane writes are temporarily fenced"},
	})
	if got := staleRows(); got != "0" {
		t.Fatalf("split-brain: the stale ex-primary holds %s test row(s) written after the promotion", got)
	}

	// The endpoint returns to the promoted primary: the fence lifts by itself.
	endpoint.repoint(replica.addr)
	for _, region := range regions {
		shipped.Await(t, region.name+" lifts the fence", 30*time.Second, func() bool {
			code, ready := region.readiness(t, A.cookie)
			return code == http.StatusOK && ready.Cluster != nil && ready.Cluster.WritesUsable && !ready.Cluster.PoolFenced
		})
	}
	testsupport.RenderUI(t, testsupport.RenderSpec{
		URL:            stack.BaseURL + "/ui/admin?section=operations",
		Cookies:        []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: A.cookie}},
		TrustCertFiles: stack.TrustCerts(), CAFile: stack.CAFile,
		Expect: []string{"Actionable readiness findings"},
		Absent: []string{"Control-plane writes are temporarily fenced"},
	})

	// --- Runbook step 6: re-clone the old region as a standby ------------------
	lab.docker(time.Minute, "rm", "--force", "--volumes", primary.name)
	rebuilt := lab.startStandby("rebuilt", replica)
	shipped.Await(t, "the rebuilt standby carries the current epoch", 30*time.Second, func() bool {
		out, err := rebuilt.tryPSQL(database, "SELECT writer_epoch FROM cluster_state WHERE id")
		return err == nil && out == stamped
	})
	// An endpoint that names a standby is a half-finished failover.
	endpoint.repoint(rebuilt.addr)
	refuseEveryWrite(t, regions, A.cookie, "standby", stamp, "read-only standby")
	endpoint.repoint(replica.addr)
	for _, region := range regions {
		shipped.Await(t, region.name+" reports the promoted writer again", 30*time.Second, func() bool {
			code, ready := region.readiness(t, A.cookie)
			return code == http.StatusOK && ready.Cluster != nil && ready.Cluster.WritesUsable
		})
	}
	var final observedTest
	shipped.Await(t, "region-b writes to the promoted primary again", 30*time.Second, func() bool {
		code, raw, _ := regionB.call(t, B.cookie, http.MethodPost, "/v1/tests", testBody("final-b-"+stamp))
		if code == http.StatusServiceUnavailable {
			return false
		}
		if code != http.StatusCreated || json.Unmarshal(raw, &final) != nil {
			t.Fatalf("region-b's write after the rebuild = %d: %s", code, raw)
		}
		return true
	})

	// The deployment holds exactly the acknowledged writes, each for its tenant.
	proveOwnership("after the old region rejoined")
	listedA, listedB := regionB.tests(t, A.token), regionA.tests(t, B.token)
	if len(listedA) != 2 || listedA[post.Name] != post.ID || len(listedB) != 2 || listedB[final.Name] != final.ID {
		t.Fatalf("the promoted primary must hold exactly the acknowledged tests: tenant A %v, tenant B %v", listedA, listedB)
	}

	// --- Runbook step 8: every tenant's audit chain holds across the failover --
	// Step 7 restores telemetry from an off-region backup: scripts/backup_restore_drill.sh walks it.
	for _, region := range regions {
		for _, tenant := range tenants {
			region.cli(t, tenant.token, nil, "audit", "verify") // a broken chain ends the command with an error
		}
	}
}
