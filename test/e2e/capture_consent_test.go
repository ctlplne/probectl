// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// captureWorkload holds this test's own TLS traffic, in a Pod of its own: a server and
// two clients of the same program and the same TLS library, each in a container of its
// own. The tenant opts in the container "orders" only, which asks every quarter of a
// minute and stays connected long enough for the agent to find it before it sends. Its
// neighbor "ledger" asks all the time and says how often. Both carry a canary in their
// query string.
const captureWorkload = `apiVersion: v1
kind: Pod
metadata: {name: shop, labels: {app: shop}}
spec:
  containers:
  - name: server
    image: %[1]q
    command: ["sh", "-c"]
    args:
    - |
      openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=shop -keyout /tmp/key -out /tmp/cert -days 1
      exec openssl s_server -accept 8443 -cert /tmp/cert -key /tmp/key -www >/dev/null
  - name: orders
    image: %[1]q
    command: ["sh", "-c"]
    args:
    - |
      while :; do { sleep 14; printf 'GET /items/42?card=%[2]s HTTP/1.1\r\nHost: shop\r\n\r\n'; sleep 3; } | openssl s_client -connect 127.0.0.1:8443 -quiet >/dev/null 2>&1; done
  - name: ledger
    image: %[1]q
    command: ["sh", "-c"]
    args:
    - |
      while :; do { printf 'GET /ledger/42?card=%[2]s HTTP/1.1\r\nHost: shop\r\n\r\n'; sleep 0.3; } | openssl s_client -connect 127.0.0.1:8443 -quiet 2>/dev/null | grep -q '^HTTP/1.0 200' && echo asked; done
`

const captureCanary = "e2ecanary4111"

type capturePosture struct {
	Enabled       bool     `json:"enabled"`
	Active        bool     `json:"active"`
	State         string   `json:"state"`
	EffectiveMode string   `json:"effective_mode"`
	Scope         []string `json:"scope"`
}

func (c *cluster) posture(t *testing.T, reader api) (p capturePosture) {
	t.Helper()
	var agent struct {
		Posture *capturePosture `json:"l7_capture_posture"`
	}
	reader.json(t, http.StatusOK, http.MethodGet, "/v1/agents/"+c.agent, nil, &agent)
	if agent.Posture != nil {
		p = *agent.Posture
	}
	return p
}

// capturedCalls are the protocols of the tenant's edges that carry parsed calls. The
// preview names no program and no peer of a captured call (docs/ebpf-l7-capture.md).
func capturedCalls(t *testing.T, reader api) (protocols []string) {
	t.Helper()
	var service struct {
		Items []struct {
			Source     string `json:"source"`
			L7Protocol string `json:"l7_protocol"`
		} `json:"items"`
	}
	reader.json(t, http.StatusOK, http.MethodGet, "/v1/ebpf/service-map?limit=1000", nil, &service)
	for _, edge := range service.Items {
		if edge.L7Protocol != "" {
			protocols = append(protocols, edge.L7Protocol)
		}
	}
	return protocols
}

// callsRead is how many calls the running agent has read since it started, by its own log.
func (c *cluster) callsRead(t *testing.T) (total int) {
	t.Helper()
	for _, count := range regexp.MustCompile(`"l7_total":(\d+)`).FindAllStringSubmatch(c.kubectl(t, "-n", agentsSpace, "logs", c.agentPod(t)), -1) {
		total, _ = strconv.Atoi(count[1])
	}
	return total
}

// proveCaptureConsent proves consented TLS capture through the shipped chart and image
// on a real kernel with several CPUs (docs/ebpf-l7-capture.md): the tenant's floor
// refuses an agent that asks for more, only the tenant's own admin raises it, one
// container's calls are then read and no other's, and a tenant that never asked is
// untouched. A kind node is a container itself, so naming a program there is refused
// (DPR-1309); TestLiveScopedCaptureWithTheChartsPrivileges proves that form on a kernel
// of its own. It adds no capture code; it turns on what ships, for traffic this test
// makes itself.
func proveCaptureConsent(t *testing.T, r *release, reg registry, digest string, red, blue *cluster) {
	const space = "shop"
	dev, err := os.ReadFile(filepath.Join(r.root, composeF))
	if err != nil {
		t.Fatal(err)
	}
	pinned := regexp.MustCompile(`image: (postgres:\S+@sha256:[0-9a-f]{64})`).FindSubmatch(dev) // it carries the openssl command
	if pinned == nil {
		t.Fatalf("%s pins no Postgres image", composeF)
	}
	repo := registryHost + "/ctlplne/e2e-tls-workload"
	file := filepath.Join(r.work, "shop.yaml")
	writeFile(t, file, fmt.Sprintf(captureWorkload, repo+"@"+reg.push(t, string(pinned[1]), repo+":e2e"), captureCanary))
	red.kubectl(t, "create", "namespace", space)
	red.kubectl(t, "-n", space, "apply", "-f", file)
	red.kubectl(t, "-n", space, "wait", "--for=condition=Ready", "pod/shop", "--timeout=3m")
	// A real node has tracefs mounted by its init system; a kind node does not.
	runCmd(t, r.root, nil, "docker", "exec", red.node+"-control-plane", "sh", "-c",
		"mountpoint -q /sys/kernel/tracing || mount -t tracefs tracefs /sys/kernel/tracing")

	scopes := []string{"tenant.read", "agent.read", "topology.read", "governance.read", "governance.write", "audit.read"}
	reader, blueReader := r.as(t, red.tenant, red.email, scopes), r.as(t, blue.tenant, blue.email, scopes)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("kubectl", "--kubeconfig", red.kubeconfig, "-n", space, "logs", "shop", "--all-containers", "--tail=5").CombinedOutput()
			t.Logf("---- workload ----\n%s\n---- posture ----\n%+v\n---- captured ----\n%v", out, red.posture(t, reader), capturedCalls(t, reader))
		}
	})
	red.capture = map[string]any{"enabled": true, "consentTenant": red.tenant, "scope": []string{"exe:/usr/bin/openssl"}, "redaction": "full"}
	red.install(t, digest)

	// The tenant's floor is still the default, so an agent asked for more refuses.
	waitFor(t, "red's agent to refuse capture above the tenant's floor", 2*time.Minute, func() bool {
		r.running()
		p := red.posture(t, reader)
		return p.Enabled && p.State == "refused_floor" && !p.Active
	})
	if captured := capturedCalls(t, reader); len(captured) != 0 {
		t.Fatalf("calls were captured before the tenant allowed it: %v", captured)
	}

	floor := func(mode string) {
		t.Helper()
		reader.json(t, http.StatusOK, http.MethodPut, "/v1/ebpf/l7-capture-policy", map[string]string{"redaction": mode}, nil)
	}
	floor("full")
	// The control plane keeps a tenant's floor for 30 seconds, and an agent takes a
	// looser one only when it starts.
	time.Sleep(31 * time.Second)
	red.kubectl(t, "-n", agentsSpace, "rollout", "restart", "daemonset/agent-probectl-agent")
	red.kubectl(t, "-n", agentsSpace, "rollout", "status", "daemonset/agent-probectl-agent", "--timeout=3m")
	// Process numbers mean something else on this node than in the kernel, so a program
	// named by its path would be another one there.
	waitFor(t, "red's agent to refuse a program named by its path", 2*time.Minute, func() bool {
		r.running()
		p := red.posture(t, reader)
		return p.State == "attach_failed" && !p.Active
	})
	if agent := red.kubectl(t, "-n", agentsSpace, "logs", red.agentPod(t)); !strings.Contains(agent, "name the workload with cgroup:/abs/path instead") {
		t.Fatalf("the refusal does not say what to do:\n%s", agent)
	}

	// The container "orders" is a cgroup, and that means the same everywhere.
	id := strings.TrimPrefix(strings.TrimSpace(red.kubectl(t, "-n", space, "get", "pod", "shop", "-o",
		`jsonpath={.status.containerStatuses[?(@.name=="orders")].containerID}`)), "containerd://")
	dir := strings.TrimSpace(runCmdOutput(t, r.root, nil, "docker", "exec", red.node+"-control-plane", "sh", "-c",
		"cd /sys/fs/cgroup && find . -type d -name 'cri-containerd-"+id+".scope'"))
	if len(id) != 64 || !strings.HasPrefix(dir, "./") || strings.Contains(dir, "\n") {
		t.Fatalf("the container %q has no single cgroup: %q", id, dir)
	}
	red.capture["scope"] = []string{"cgroup:/host/sys/fs/cgroup/" + strings.TrimPrefix(dir, "./")}
	red.install(t, digest)
	waitFor(t, "red's agent to capture under the raised floor", 2*time.Minute, func() bool {
		r.running()
		p := red.posture(t, reader)
		return p.Active && p.State == "capturing" && p.EffectiveMode == "full"
	})
	asked := func() int {
		return strings.Count(red.kubectl(t, "-n", space, "logs", "shop", "-c", "ledger"), "asked")
	}
	before := asked()
	waitFor(t, "the opted-in container's calls in red's service map", 3*time.Minute, func() bool {
		r.running()
		return slices.Contains(capturedCalls(t, reader), "http1") && red.callsRead(t) >= 2
	})
	waitFor(t, "its neighbor to have asked a hundred times", 3*time.Minute, func() bool { return asked()-before >= 100 })
	if read := red.callsRead(t); read > 40 {
		t.Fatalf("the agent read %d calls while the opted-in container made a few and its neighbor %d: a container outside the scope was captured", read, asked()-before)
	}

	// The chart grants CAP_BPF and CAP_PERFMON, which leaves one way to attach. It is the
	// way that failed on every node with more than one CPU (DPR-1130).
	if agent := red.kubectl(t, "-n", agentsSpace, "logs", red.agentPod(t)); !strings.Contains(agent, `"mechanism":"tracefs"`) {
		t.Fatalf("the agent did not attach through tracefs, so this run does not prove that way:\n%s", agent)
	}

	// Blue never consented: its agent captures nothing and it sees nothing of red's.
	if p := blue.posture(t, blueReader); p.Enabled || p.Active {
		t.Fatalf("blue's agent captures without consent: %+v", p)
	}
	if captured := capturedCalls(t, blueReader); len(captured) != 0 {
		t.Fatalf("CROSS-TENANT ACCESS: blue sees captured calls: %v", captured)
	}

	// Narrowing the tenant's floor stops the running capture.
	floor("metadata")
	waitFor(t, "red's agent to stop when the floor tightens", 2*time.Minute, func() bool {
		r.running()
		p := red.posture(t, reader)
		return !p.Active && p.State != "capturing"
	})

	var trail struct {
		Items []struct {
			Action string `json:"action"`
		} `json:"items"`
	}
	body := reader.json(t, http.StatusOK, http.MethodGet, "/v1/audit?limit=200", nil, &trail)
	seen := map[string]int{}
	for _, event := range trail.Items {
		seen[event.Action]++
	}
	if seen["ebpf.l7_capture_policy_set"] < 2 || seen["agent.l7_capture.posture"] < 2 {
		t.Fatalf("the audit trail misses the consent or the capture: %v", seen)
	}
	// Nothing of the request's query string is kept, not even in full mode.
	raw, _ := json.Marshal(capturedCalls(t, reader))
	logs := runCmdOutput(t, r.root, nil, "docker", "logs", r.project+"-control")
	for where, text := range map[string]string{"audit trail": string(body), "service map": string(raw), "control plane's log": logs} {
		if strings.Contains(text, captureCanary) {
			t.Fatalf("the request's canary is in the %s", where)
		}
	}
	red.capture = nil
	t.Logf("consented capture PASS: refused above the default floor, allowed only by the tenant's own admin and audited; a program named by its path was refused on this nested node; one opted-in container's HTTP calls were read inside its own TLS library, a busier neighbor on that library was not; blue saw nothing; the capture stopped when the floor tightened")
}
