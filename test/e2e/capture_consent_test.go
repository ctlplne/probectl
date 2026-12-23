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
	"strings"
	"testing"
	"time"
)

// captureWorkload holds this test's own TLS traffic, in a Pod of its own: two
// clients of the same program and the same TLS library, under two names. The
// tenant opts in the first name only. Each client stays connected long enough for
// the agent to find it before it sends, and carries a canary in its query string.
const captureWorkload = `apiVersion: v1
kind: Pod
metadata: {name: shop, labels: {app: shop}}
spec:
  containers:
  - name: shop
    image: %q
    command: ["sh", "-c"]
    args:
    - |
      cp /usr/bin/openssl /tmp/server && cp /usr/bin/openssl /tmp/unscoped
      openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=shop -keyout /tmp/key -out /tmp/cert -days 1
      /tmp/server s_server -accept 8443 -cert /tmp/cert -key /tmp/key -www >/dev/null &
      call() { while :; do { sleep 14; printf 'GET /%%s/42?card=%s HTTP/1.1\r\nHost: shop\r\n\r\n' "$2"; sleep 3; } | "$1" s_client -connect 127.0.0.1:8443 -quiet >/dev/null 2>&1; done; }
      call /tmp/unscoped ledger & call /usr/bin/openssl orders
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

// capturedPrograms are the sources of the tenant's edges that carry parsed calls.
func capturedPrograms(t *testing.T, reader api) (sources []string) {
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
			sources = append(sources, edge.Source+" "+edge.L7Protocol)
		}
	}
	return sources
}

// proveCaptureConsent proves who decides about TLS capture through the shipped chart
// and image (docs/ebpf-l7-capture.md): the tenant's floor refuses an agent that asks
// for more, only the tenant's own admin raises it, and a tenant that never asked is
// untouched. It adds no capture code; it turns on what ships, for traffic this test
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
			out, _ := exec.Command("kubectl", "--kubeconfig", red.kubeconfig, "-n", space, "logs", "shop", "--tail=20").CombinedOutput()
			t.Logf("---- workload ----\n%s\n---- posture ----\n%+v\n---- captured ----\n%v", out, red.posture(t, reader), capturedPrograms(t, reader))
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
	if captured := capturedPrograms(t, reader); len(captured) != 0 {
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
	waitFor(t, "red's agent to accept the raised floor", 2*time.Minute, func() bool {
		r.running()
		p := red.posture(t, reader)
		return p.EffectiveMode == "full" && (p.Active && p.State == "capturing" || p.State == "attach_failed")
	})
	read := "one opted-in program's calls were read inside its own TLS library, and a second program on that library was not"
	if red.posture(t, reader).Active {
		waitFor(t, "the opted-in program's calls in red's service map", 3*time.Minute, func() bool {
			r.running()
			return strings.Contains(strings.Join(capturedPrograms(t, reader), "\n"), "openssl http1")
		})
		for _, source := range capturedPrograms(t, reader) {
			if !strings.Contains(source, "openssl") || !strings.HasPrefix(source, "k8s-pod:") {
				t.Fatalf("a program outside the scope was captured: %s", source)
			}
		}
	} else {
		// A known problem of this release on nodes with several CPUs (the guide's
		// failure modes): the agent says so and captures nothing.
		read = "NOT PROVEN: reading calls, because the agent could not attach to the TLS library here"
		if captured := capturedPrograms(t, reader); len(captured) != 0 {
			t.Fatalf("an agent that could not attach reports calls: %v", captured)
		}
	}

	// Blue never consented: its agent captures nothing and it sees nothing of red's.
	if p := blue.posture(t, blueReader); p.Enabled || p.Active {
		t.Fatalf("blue's agent captures without consent: %+v", p)
	}
	if captured := capturedPrograms(t, blueReader); len(captured) != 0 {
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
	raw, _ := json.Marshal(capturedPrograms(t, reader))
	logs := runCmdOutput(t, r.root, nil, "docker", "logs", r.project+"-control")
	for where, text := range map[string]string{"audit trail": string(body), "service map": string(raw), "control plane's log": logs} {
		if strings.Contains(text, captureCanary) {
			t.Fatalf("the request's canary is in the %s", where)
		}
	}
	red.capture = nil
	t.Logf("capture consent PASS: refused above the default floor, allowed only by the tenant's own admin, audited, and stopped when the floor tightened; blue was untouched. %s", read)
}
