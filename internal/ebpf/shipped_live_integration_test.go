// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration && linux

package ebpf_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// The F11 real-stack receipt. The SHIPPED probectl-ebpf-agent, built the way
// the release builds it (-tags ebpf, so the CO-RE loader and the digest
// manifest of its embedded objects are linked in), runs on this host's real
// kernel under the identity its unit grants (CAP_BPF + CAP_PERFMON, not root),
// holds a tenant-bound mTLS identity from real enrollment, and observes real
// TCP connections a marked process opens. What it publishes crosses the
// tenant's authenticated bus lane into ClickHouse and is read back through
// the session API, the CLI and the rendered eBPF plane page. Each tenant runs
// its own agent in turn on the one kernel, so each tenant's rows hold only the
// traffic of its own window; the sibling's marked process never appears.
//
// Nothing here replays a fixture: the agent config names no fixture_path.

const (
	liveTrafficTargetEnv = "PROBECTL_TEST_EBPF_TRAFFIC_TARGET"
	liveTrafficHelper    = "TestShippedLiveEBPFTrafficHelper"
	// The capability set of deploy/packaging/systemd/probectl-ebpf-agent.service.
	liveUnitCaps = "cap_bpf,cap_perfmon+ep"
)

type liveEBPFLane struct {
	id, slug, cookie, agent, identity, marker string
	port                                      int
}

type liveEBPFEdge struct {
	AgentID         string `json:"agent_id"`
	Source          string `json:"source"`
	Destination     string `json:"destination"`
	DestinationPort int    `json:"destination_port"`
	Bytes           uint64 `json:"bytes"`
}

type liveEBPFServiceMap struct {
	Items   []liveEBPFEdge `json:"items"`
	Running bool           `json:"ebpf_running"`
	Source  string         `json:"source"`
}

func TestShippedLiveEBPFAgentReachesOnlyItsTenant(t *testing.T) {
	requireLiveEBPFHost(t)
	stack := shipped.Start(t, shipped.Options{Name: "ebpflive", TenantBand: 3})
	agentBinary := buildLiveEBPFAgent(t, stack)
	operator := stack.OnboardOperator(t, "root@msp-ebpf-receipt.example")
	stamp := strconv.FormatInt(time.Now().UnixNano(), 36)
	lanes := [2]liveEBPFLane{}
	for i, email := range []string{"ada@acme.example", "bob@globex.example"} {
		lane := &lanes[i]
		lane.slug = fmt.Sprintf("ebpf-%s-%d", stamp, i)
		var tenant struct{ ID string }
		stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": operator}, &tenant, "provider", "create-tenant", "--body",
			fmt.Sprintf(`{"slug":%q,"name":%q,"isolation_model":"hybrid"}`, lane.slug, lane.slug))
		lane.id = tenant.ID
		lane.cookie = stack.SignIn(t, lane.id, email, lane.slug)
		registerLiveEBPFCollector(t, stack, lane)
		// The process name the kernel reports for the traffic source: 13 of
		// the 15 characters a comm holds, unique to this tenant and run.
		lane.marker = "pc" + string(rune('a'+i)) + liveRandomHex(t, 5)
	}
	// One agent at a time on the one kernel: an agent sees every connection
	// on its host, so the tenants' observation windows must not overlap.
	for i := range lanes {
		runLiveEBPFLane(t, stack, agentBinary, &lanes[i])
	}
	unregistered, unregisteredMarker := runUnregisteredLiveEBPFAgent(t, stack, agentBinary, lanes[0])
	for i, lane := range lanes {
		sibling := lanes[1-i]
		got := readLiveServiceMap(t, stack, lane.cookie)
		if !got.Running || got.Source != "store" {
			t.Fatalf("%s: the service map did not come from the durable eBPF store: running=%v source=%q", lane.slug, got.Running, got.Source)
		}
		if _, ok := liveEdge(got, lane); !ok {
			t.Fatalf("%s: its own observed connection left the service map", lane.slug)
		}
		for _, edge := range got.Items {
			if strings.Contains(edge.Source, sibling.marker) || edge.AgentID == sibling.agent {
				t.Fatalf("%s: the service map holds the sibling tenant's observation: %+v", lane.slug, edge)
			}
			if edge.AgentID != lane.agent || strings.Contains(edge.Source, unregisteredMarker) {
				t.Fatalf("%s: a stored edge was not observed by the tenant's registered agent (unregistered sender %s): %+v", lane.slug, unregistered, edge)
			}
		}
		checkLiveEBPFStore(t, stack, lane, sibling)
		if code, _ := stack.Do(t, lane.cookie, http.MethodGet, "/v1/agents/"+sibling.agent, nil); code != http.StatusNotFound {
			t.Fatalf("%s: the sibling tenant's eBPF agent answered %d, want 404", lane.slug, code)
		}
		token := stack.APIToken(t, lane.cookie, "topology.read")
		var output json.RawMessage
		stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": token}, &output, "ebpf", "service-map", "--query", "limit=1000")
		if !bytes.Contains(output, []byte(lane.marker)) || !bytes.Contains(output, []byte(lane.agent)) ||
			bytes.Contains(output, []byte(sibling.marker)) || bytes.Contains(output, []byte(sibling.agent)) {
			t.Fatalf("%s: the eBPF CLI output is not exactly its tenant's service map", lane.slug)
		}
		testsupport.RenderUI(t, testsupport.RenderSpec{
			URL: stack.BaseURL + "/ui/planes/ebpf", CAFile: stack.CAFile, TrustCertFiles: stack.TrustCerts(),
			Theme:   []string{"light", "dark"}[i],
			Cookies: []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: lane.cookie}},
			Expect:  []string{"eBPF", lane.marker}, Absent: []string{sibling.marker},
		})
	}
}

// TestShippedLiveEBPFTrafficHelper is the marked traffic source, not a test:
// the receipt re-executes this binary through a symlink (the kernel takes the
// process name from it) with a target set. It opens real TCP connections,
// then stays alive until its stdin closes so the agent can still read its
// /proc entry when the connection events arrive.
func TestShippedLiveEBPFTrafficHelper(t *testing.T) {
	target := os.Getenv(liveTrafficTargetEnv)
	if target == "" {
		return
	}
	payload := bytes.Repeat([]byte("probectl-ebpf-receipt "), 64<<10)
	for i := 0; i < 3; i++ {
		conn, err := net.DialTimeout("tcp4", target, 10*time.Second)
		if err != nil {
			t.Fatalf("connect to the receipt listener: %v", err)
		}
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("send to the receipt listener: %v", err)
		}
		if err := conn.Close(); err != nil {
			t.Fatalf("close the receipt connection: %v", err)
		}
	}
	fmt.Println("traffic-sent")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// requireLiveEBPFHost checks what only the host can provide. In the required
// lane a missing piece fails the receipt; it never passes by skipping.
func requireLiveEBPFHost(t *testing.T) {
	t.Helper()
	// The package directory is the working directory of its tests.
	for _, generated := range []string{"l4flow_bpfel.o", "l4flow_bpfel.go", "bpf_digests_ebpf.go"} {
		if _, err := os.Stat(generated); err != nil {
			testsupport.SkipOrFatal(t, "the BPF objects are not generated (%s): run scripts/run-ebpf-toolchain.sh with gen_bpf.sh and gendigests first, as CI does", generated)
		}
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		testsupport.SkipOrFatal(t, "this kernel exposes no BTF at /sys/kernel/btf/vmlinux: %v", err)
	}
	if os.Geteuid() == 0 {
		return
	}
	for _, tool := range []string{"sudo", "setcap"} {
		if _, err := exec.LookPath(tool); err != nil {
			testsupport.SkipOrFatal(t, "%s is needed to grant the agent binary its unit capabilities: %v", tool, err)
		}
	}
	if out, err := exec.Command("sudo", "-n", "true").CombinedOutput(); err != nil {
		testsupport.SkipOrFatal(t, "passwordless sudo is needed to grant the agent binary its unit capabilities: %v %s", err, out)
	}
}

// registerLiveEBPFCollector registers the lane's eBPF collector the way a
// tenant admin does: a one-time enroll token minted in the tenant's session,
// redeemed with a CSR whose key never leaves the agent's identity directory.
// The control plane mints the agent id and signs the eBPF-plane SVID that
// names the tenant.
func registerLiveEBPFCollector(t *testing.T, stack *shipped.Stack, lane *liveEBPFLane) {
	t.Helper()
	code, body := stack.Do(t, lane.cookie, http.MethodPost, "/v1/agents/enroll-tokens", map[string]any{"name": lane.slug})
	var minted struct {
		Token string `json:"token"`
	}
	if code != http.StatusCreated || json.Unmarshal(body, &minted) != nil || minted.Token == "" {
		t.Fatalf("%s: mint an enroll token: status %d", lane.slug, code)
	}
	csr, key, err := crypto.CreateCSR(lane.slug)
	if err != nil {
		t.Fatal(err)
	}
	code, body = stack.Do(t, lane.cookie, http.MethodPost, "/v1/collectors/register", map[string]any{
		"token": minted.Token, "plane": "ebpf", "hostname": lane.slug, "csr_pem": string(csr),
	})
	var registered struct {
		AgentID string `json:"agent_id"`
		SVID    *struct {
			CertPEM  string `json:"cert_pem"`
			SPIFFEID string `json:"spiffe_id"`
		} `json:"svid"`
	}
	if code != http.StatusCreated || json.Unmarshal(body, &registered) != nil || registered.AgentID == "" || registered.SVID == nil {
		t.Fatalf("%s: register the eBPF collector: status %d", lane.slug, code)
	}
	if registered.SVID.SPIFFEID != crypto.EBPFSPIFFEID(lane.id, registered.AgentID) {
		t.Fatalf("%s: the collector identity %q does not name its tenant and agent", lane.slug, registered.SVID.SPIFFEID)
	}
	lane.agent = registered.AgentID
	lane.identity = filepath.Join(stack.Dir, "identity-"+lane.slug)
	if err := os.Mkdir(lane.identity, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, pem := range map[string][]byte{"cert.pem": []byte(registered.SVID.CertPEM), "key.pem": key} {
		if err := os.WriteFile(filepath.Join(lane.identity, name), pem, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// buildLiveEBPFAgent builds the shipped agent with the live loader, as
// deploy/docker/Dockerfile.ebpf does, and grants it the unit's capabilities.
func buildLiveEBPFAgent(t *testing.T, stack *shipped.Stack) string {
	t.Helper()
	out := filepath.Join(stack.Dir, "probectl-ebpf-agent-live")
	build := exec.Command("go", "build", "-tags", "ebpf", "-o", out, "./cmd/probectl-ebpf-agent")
	build.Dir = stack.Root
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if raw, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the live eBPF agent: %v\n%s", err, raw)
	}
	if os.Geteuid() != 0 {
		if raw, err := exec.Command("sudo", "-n", "setcap", liveUnitCaps, out).CombinedOutput(); err != nil {
			t.Fatalf("grant the agent binary %s: %v\n%s", liveUnitCaps, err, raw)
		}
	}
	return out
}

func runLiveEBPFLane(t *testing.T, stack *shipped.Stack, agentBinary string, lane *liveEBPFLane) {
	t.Helper()
	label := "ebpf-" + lane.slug
	startLiveEBPFAgent(t, stack, agentBinary, label, lane.id, lane.agent, lane.slug, fmt.Sprintf(`control_plane:
  grpc_addr: %q
  cert_file: %q
  key_file: %q
  ca_file: %q
  server_name: "localhost"
  rotate_url: %q
`, stack.AgentAddr, filepath.Join(lane.identity, "cert.pem"), filepath.Join(lane.identity, "key.pem"), stack.CAFile, stack.BaseURL))

	// The tenant-bound certificate is what the control plane reads the tenant
	// from: the posture the agent reports over that channel lands on its own
	// registered row.
	shipped.Await(t, lane.slug+" posture recorded over the agent's mTLS channel", 60*time.Second, func() bool {
		code, body := stack.Do(t, lane.cookie, http.MethodGet, "/v1/agents/"+lane.agent, nil)
		var registered struct {
			Posture *struct {
				ReportedAt time.Time `json:"reported_at"`
			} `json:"l7_capture_posture"`
		}
		return code == http.StatusOK && json.Unmarshal(body, &registered) == nil &&
			registered.Posture != nil && !registered.Posture.ReportedAt.IsZero()
	})

	var release func()
	lane.port, release = sendLiveMarkedTraffic(t, stack, lane.marker)
	shipped.Await(t, lane.slug+" observed connection in its tenant's service map", 2*time.Minute, func() bool {
		_, ok := liveEdge(readLiveServiceMap(t, stack, lane.cookie), *lane)
		return ok
	})
	release()
	// Decommission this tenant's agent before the next tenant's attaches.
	stack.Stop(t, label)
}

// runUnregisteredLiveEBPFAgent is the refusal half of authenticated
// ingestion: the same shipped agent on the same kernel, publishing on the
// tenant's own lane under the tenant's own id, but with an agent id the
// tenant never registered. The control plane must refuse its batches; the
// caller then finds no row and no edge that names it.
func runUnregisteredLiveEBPFAgent(t *testing.T, stack *shipped.Stack, agentBinary string, lane liveEBPFLane) (agentID, marker string) {
	t.Helper()
	agentID, marker = uuid.NewString(), "pcx"+liveRandomHex(t, 5)
	label := "ebpf-unregistered"
	startLiveEBPFAgent(t, stack, agentBinary, label, lane.id, agentID, lane.slug, "")
	_, release := sendLiveMarkedTraffic(t, stack, marker)
	shipped.Await(t, "the control plane's refusal of the unregistered eBPF agent", 2*time.Minute, func() bool {
		raw, err := os.ReadFile(stack.Log)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range bytes.Split(raw, []byte("\n")) {
			if bytes.Contains(line, []byte("REJECTED batch")) && bytes.Contains(line, []byte(agentID)) {
				return true
			}
		}
		return false
	})
	release()
	stack.Stop(t, label)
	return agentID, marker
}

// startLiveEBPFAgent runs the shipped agent on the live kernel source for
// tenant and agentID on the tenant's bus lane, and returns once the shipped
// readiness probe says its programs are attached and streaming.
func startLiveEBPFAgent(t *testing.T, stack *shipped.Stack, agentBinary, label, tenant, agentID, slug, channel string) {
	t.Helper()
	brokers, err := json.Marshal(testsupport.KafkaBrokers())
	if err != nil {
		t.Fatal(err)
	}
	health := filepath.Join(stack.Dir, "health-"+label)
	if err := os.Mkdir(health, 0o700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(stack.Dir, label+".yaml")
	if err := os.WriteFile(config, []byte(fmt.Sprintf(`apiVersion: probectl.io/ebpf-agent/v1
tenant_id: %q
agent_id: %q
host: %q
bus:
  mode: kafka
  brokers: %s
  namespace: %q
%sflush_interval: 1s
health_state_dir: %q
`, tenant, agentID, slug, brokers, "t-"+slug, channel, health)), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := stack.StartProcess(t, label, agentBinary, []string{"-config", config}, []string{
		"PROBECTL_EBPF_METRICS_ADDR=127.0.0.1:0",
		"PROBECTL_EBPF_BUS_ALLOW_PLAINTEXT=true", // the dev stack's Kafka is plaintext
	})
	shipped.Await(t, label+" live eBPF agent readiness", 90*time.Second, func() bool {
		return exec.Command(agentBinary, "healthcheck", "--ready", "--state-dir", health).Run() == nil
	})
	agentLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(agentLog, []byte(`"mode":"live"`)) || !bytes.Contains(agentLog, []byte(`"compiled":true`)) {
		t.Fatalf("%s: the agent did not come up on the live kernel source:\n%s", label, agentLog)
	}
	// The release integrity proof reads this line (scripts/release_ebpf_integrity.sh):
	// the digest of the object the agent handed to the kernel.
	if !bytes.Contains(agentLog, []byte(`"msg":"ebpf BPF object matched the build manifest and was handed to the kernel","object":"l4flow","sha256":"`)) {
		t.Fatalf("%s: the agent did not log the digest of the BPF object it loaded:\n%s", label, agentLog)
	}
}

// sendLiveMarkedTraffic opens a loopback listener and has a process named
// marker connect to it. The process stays alive until release, which also
// requires that it sent its traffic and exited cleanly.
func sendLiveMarkedTraffic(t *testing.T, stack *shipped.Stack, marker string) (port int, release func()) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, conn); _ = conn.Close() }()
		}
	}()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	named := filepath.Join(stack.Dir, marker)
	if err := os.Symlink(self, named); err != nil {
		t.Fatal(err)
	}
	helper := exec.Command(named, "-test.run=^"+liveTrafficHelper+"$", "-test.count=1")
	helper.Env = append(os.Environ(), liveTrafficTargetEnv+"="+listener.Addr().String())
	hold, err := helper.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var helperOut bytes.Buffer
	helper.Stdout, helper.Stderr = &helperOut, &helperOut
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- helper.Wait() }()
	t.Cleanup(func() { _ = hold.Close(); _ = helper.Process.Kill(); _ = listener.Close() })
	return listener.Addr().(*net.TCPAddr).Port, func() {
		t.Helper()
		if err := hold.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-exited:
			if err != nil || !strings.Contains(helperOut.String(), "traffic-sent") {
				t.Fatalf("the marked traffic source %s failed: %v\n%s", marker, err, helperOut.String())
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("the marked traffic source %s did not exit", marker)
		}
		_ = listener.Close()
	}
}

// checkLiveEBPFStore reads the tenant's own ClickHouse database, where its
// siloed eBPF plane writes: every row there is this tenant's, observed by its
// own registered agent, and none carries the sibling's marked process.
func checkLiveEBPFStore(t *testing.T, stack *shipped.Stack, lane, sibling liveEBPFLane) {
	t.Helper()
	token := stack.APIToken(t, lane.cookie, "tenant.read")
	var posture struct {
		SiloRouting struct {
			ClickHouseDatabase string `json:"clickhouse_database"`
		} `json:"silo_routing"`
	}
	stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": token}, &posture, "isolation", "status")
	database := posture.SiloRouting.ClickHouseDatabase
	if !strings.HasPrefix(database, "probectl_t_") || strings.ContainsAny(database, " .;'`") {
		t.Fatalf("%s: unexpected tenant ClickHouse database %q", lane.slug, database)
	}
	body, err := shipped.CHQuery(shipped.CHURL(), fmt.Sprintf(
		"SELECT countIf(tenant_id = '%s' AND agent_id = '%s' AND position(src_workload, '%s') > 0 AND dst_port = %d AND bytes > 0), "+
			"countIf(tenant_id != '%s' OR agent_id != '%s'), countIf(position(src_workload, '%s') > 0) FROM %s.probectl_ebpf_edges",
		lane.id, lane.agent, lane.marker, lane.port, lane.id, lane.agent, sibling.marker, database))
	if err != nil {
		t.Fatalf("%s: read the tenant's eBPF edges in ClickHouse: %v", lane.slug, err)
	}
	var own, foreign, siblingRows int
	if _, err := fmt.Sscan(strings.TrimSpace(body), &own, &foreign, &siblingRows); err != nil {
		t.Fatalf("%s: ClickHouse answered %q: %v", lane.slug, body, err)
	}
	if own == 0 || foreign != 0 || siblingRows != 0 {
		t.Fatalf("%s: ClickHouse database %s holds own=%d foreign=%d sibling=%d eBPF edge rows", lane.slug, database, own, foreign, siblingRows)
	}
}

func readLiveServiceMap(t *testing.T, stack *shipped.Stack, cookie string) liveEBPFServiceMap {
	t.Helper()
	code, body := stack.Do(t, cookie, http.MethodGet, "/v1/ebpf/service-map?limit=1000", nil)
	var out liveEBPFServiceMap
	if code != http.StatusOK || json.Unmarshal(body, &out) != nil {
		t.Fatalf("read the eBPF service map: status %d: %s", code, body)
	}
	return out
}

// liveEdge finds the edge the kernel observed for the lane's marked process:
// its process name as the source, the receipt listener's port as the
// destination, and real bytes.
func liveEdge(serviceMap liveEBPFServiceMap, lane liveEBPFLane) (liveEBPFEdge, bool) {
	for _, edge := range serviceMap.Items {
		if strings.Contains(edge.Source, lane.marker) && edge.DestinationPort == lane.port && edge.Bytes > 0 {
			return edge, true
		}
	}
	return liveEBPFEdge{}, false
}

func liveRandomHex(t *testing.T, n int) string {
	t.Helper()
	raw, err := crypto.Random(n)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}
