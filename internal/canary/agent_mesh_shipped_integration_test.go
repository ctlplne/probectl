// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package canary_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// meshEdge is one directed site pair as GET /v1/a2a/mesh returns it.
type meshEdge struct {
	TenantID  string             `json:"tenant_id"`
	SessionID string             `json:"session_id"`
	FromSite  string             `json:"from_site"`
	ToSite    string             `json:"to_site"`
	Status    string             `json:"status"`
	Metrics   map[string]float64 `json:"metrics"`
	Observed  string             `json:"observed_at"`
}

type meshReply struct {
	Sessions []struct {
		SessionID string `json:"session_id"`
		FromSite  string `json:"from_site"`
		ToSite    string `json:"to_site"`
	} `json:"sessions"`
	Topology []meshEdge `json:"topology"`
}

// meshSite is one site of a tenant: the shipped agent there and its label.
type meshSite struct {
	site, agent, name string
	responderTTL      string
}

type meshTenant struct {
	name, slug, model, admin, id, cookie string
	sites                                []*meshSite
}

func (m *meshTenant) do(t *testing.T, st *shipped.Stack, method, path string, body, out any, want int) {
	t.Helper()
	code, raw := st.Do(t, m.cookie, method, path, body)
	if code != want {
		t.Fatalf("%s %s %s = %d %.300s, want %d", m.name, method, path, code, raw, want)
	}
	if out != nil && json.Unmarshal(raw, out) != nil {
		t.Fatalf("%s %s %s did not return the expected JSON: %.300s", m.name, method, path, raw)
	}
}

func (m *meshTenant) request() map[string]any {
	agents := make([]map[string]string, 0, len(m.sites))
	for _, s := range m.sites {
		agents = append(agents, map[string]string{"agent_id": s.agent, "site": s.site})
	}
	return map[string]any{"agents": agents, "mode": "udp", "count": 5}
}

func (m *meshTenant) edges(t *testing.T, st *shipped.Stack) map[string]meshEdge {
	t.Helper()
	var reply meshReply
	m.do(t, st, http.MethodGet, "/v1/a2a/mesh", nil, &reply, http.StatusOK)
	out := map[string]meshEdge{}
	for _, e := range reply.Topology {
		out[e.FromSite+">"+e.ToSite] = e
	}
	return out
}

// settled reports whether every directed pair of the tenant's sites has its
// final status: measured healthy, or degraded with the loss measured.
func (m *meshTenant) settled(edges map[string]meshEdge) bool {
	if len(edges) != len(m.sites)*(len(m.sites)-1) {
		return false
	}
	for _, e := range edges {
		if e.Status == "pending" || e.Observed == "" {
			return false
		}
	}
	return true
}

// meshDiagnostics logs the coordination lines of the control plane and the
// agents when the mesh does not settle: the request lines are left out.
func meshDiagnostics(t *testing.T, logs []string) {
	t.Helper()
	for _, path := range logs {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var lines []string
		for _, line := range strings.Split(string(raw), "\n") {
			lower := strings.ToLower(line)
			if !strings.Contains(line, `"msg":"request"`) &&
				(strings.Contains(lower, "a2a") || strings.Contains(lower, "mesh") || strings.Contains(lower, "coordination")) {
				lines = append(lines, line)
			}
		}
		if len(lines) > 40 {
			lines = lines[len(lines)-40:]
		}
		t.Logf("%s coordination lines:\n%s", filepath.Base(path), strings.Join(lines, "\n"))
	}
}

// TestShippedAgentMeshMeasuresEverySitePair is the agent-to-agent receipt for
// network tests (F2): shipped agents at each site of a tenant measure each
// other in a full directed mesh, brokered by the shipped control plane, and
// the results reach the API, the CLI, an incident and the Topology page.
//
// Tenant red has three sites. Its east and west agents answer probes; its
// dark agent closes its responder right after the rendezvous (a1 ms
// responder lifetime, as a site behind a firewall that drops inbound probes
// would look to its peers), so every probe toward dark is lost while dark's
// own probes out are answered. Tenant blue, on its own bus lane, has two
// healthy sites. Each tenant starts its mesh, red through the API and blue
// through the CLI, with UDP echoes, five per pair:
//
//  1. Every directed pair is measured by the shipped agents: red's four
//     answered pairs read healthy with a round trip and jitter, the two pairs
//     into dark read degraded with all five probes lost, and blue's two pairs
//     read healthy.
//  2. The lost probes are an incident in red's tenant, naming each pair into
//     dark; blue has none.
//  3. Neither tenant sees, reads or starts anything of the other's: red's
//     mesh holds only red's sites, blue's session is not found from red, and
//     red cannot place blue's agents in a mesh.
//  4. The Topology page's site mesh card shows red's pairs with their status,
//     loss, round trip and jitter, in both themes, and none of blue's sites.
func TestShippedAgentMeshMeasuresEverySitePair(t *testing.T) {
	st := shipped.Start(t, shipped.Options{Name: "agent-mesh", TenantBand: 4})
	op := st.OnboardOperator(t, "root@msp-agent-mesh.example")
	opEnv := map[string]string{"PROBECTL_API_TOKEN": op}
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	var agentLogs []string

	red := &meshTenant{name: "red", slug: "mesh-red-" + run, model: "pooled", admin: "ada@acme.example", sites: []*meshSite{
		{site: "red-east"}, {site: "red-west"}, {site: "red-dark", responderTTL: "1ms"},
	}}
	blue := &meshTenant{name: "blue", slug: "mesh-blue-" + run, model: "hybrid", admin: "bob@globex.example", sites: []*meshSite{
		{site: "blue-north"}, {site: "blue-south"},
	}}
	for _, tn := range []*meshTenant{red, blue} {
		var row struct{ ID string }
		st.MustCLI(t, opEnv, &row, "provider", "create-tenant", "--body",
			fmt.Sprintf(`{"slug":%q,"name":%q,"isolation_model":%q}`, tn.slug, "Mesh "+tn.name, tn.model))
		tn.id = row.ID
		tn.cookie = st.SignIn(t, tn.id, tn.admin, "Mesh "+tn.name)
		for _, s := range tn.sites {
			s.agent, s.name = uuid.NewString(), "mesh-"+s.site+"-"+run
			ttl := s.responderTTL
			if ttl == "" {
				ttl = "15s"
			}
			identity := st.EnrollAgent(t, tn.id, s.agent, s.name)
			agentLogs = append(agentLogs, st.StartAgent(t, identity, s.name, []string{"tcp"}, fmt.Sprintf(`a2a:
  enabled: true
  advertise_host: "127.0.0.1"
  poll_interval: 500ms
  responder_ttl: %s
  allow_private_targets: true
`, ttl)))
		}
	}
	for _, tn := range []*meshTenant{red, blue} {
		shipped.Await(t, tn.name+"'s agents registered", 90*time.Second, func() bool {
			var agents struct {
				Items []struct {
					ID string `json:"id"`
				} `json:"items"`
			}
			code, raw := st.Do(t, tn.cookie, http.MethodGet, "/v1/agents", nil)
			if code != http.StatusOK || json.Unmarshal(raw, &agents) != nil {
				return false
			}
			for _, s := range tn.sites {
				if !slices.ContainsFunc(agents.Items, func(a struct {
					ID string `json:"id"`
				}) bool {
					return a.ID == s.agent
				}) {
					return false
				}
			}
			return true
		})
	}

	// Each tenant starts its mesh: red through the API, blue through the CLI.
	var started meshReply
	red.do(t, st, http.MethodPost, "/v1/a2a/mesh", red.request(), &started, http.StatusCreated)
	if len(started.Sessions) != 6 || len(started.Topology) != 6 {
		t.Fatalf("red's mesh started %d sessions and %d edges, want 6 directed pairs", len(started.Sessions), len(started.Topology))
	}
	body, err := json.Marshal(blue.request())
	if err != nil {
		t.Fatal(err)
	}
	var blueStarted meshReply
	st.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": st.APIToken(t, blue.cookie, "agent.read", "agent.write")},
		&blueStarted, "a2a", "start-mesh", "--body", string(body))
	if len(blueStarted.Sessions) != 2 {
		t.Fatalf("blue's CLI mesh started %d sessions, want 2", len(blueStarted.Sessions))
	}

	// 1. Every directed pair is measured by the shipped agents.
	var redEdges, blueEdges map[string]meshEdge
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(2 * time.Second) {
		redEdges, blueEdges = red.edges(t, st), blue.edges(t, st)
		if red.settled(redEdges) && blue.settled(blueEdges) {
			break
		}
		if time.Now().After(deadline) {
			meshDiagnostics(t, append([]string{st.Log}, agentLogs...))
			t.Fatalf("not every directed site pair was measured within 2m:\nred %+v\nblue %+v", redEdges, blueEdges)
		}
	}
	healthy := func(tenant string, e meshEdge) {
		t.Helper()
		if e.Status != "healthy" || e.Metrics["loss.ratio"] != 0 || e.Metrics["packets.received"] != 5 ||
			e.Metrics["rtt.avg.ms"] <= 0 || e.Metrics["jitter.ms"] < 0 {
			t.Errorf("%s's %s>%s = %+v, want healthy with five echoes, a round trip and jitter", tenant, e.FromSite, e.ToSite, e)
		}
	}
	for _, pair := range []string{"red-east>red-west", "red-west>red-east", "red-dark>red-east", "red-dark>red-west"} {
		healthy("red", redEdges[pair])
	}
	for _, pair := range []string{"red-east>red-dark", "red-west>red-dark"} {
		if e := redEdges[pair]; e.Status != "degraded" || e.Metrics["loss.ratio"] != 1 || e.Metrics["packets.sent"] != 5 ||
			e.Metrics["packets.received"] != 0 {
			t.Errorf("red's %s = %+v, want degraded with all five probes lost", pair, e)
		}
	}
	for _, pair := range []string{"blue-north>blue-south", "blue-south>blue-north"} {
		healthy("blue", blueEdges[pair])
	}
	var cli meshReply
	st.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": st.APIToken(t, red.cookie, "agent.read")}, &cli, "a2a", "mesh-status")
	if len(cli.Topology) != 6 {
		t.Fatalf("red's CLI mesh-status = %d edges, want 6", len(cli.Topology))
	}

	// 2. The lost probes are an incident in red's tenant only.
	degradedTargets := func(tn *meshTenant) map[string]bool {
		t.Helper()
		var list struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		tn.do(t, st, http.MethodGet, "/v1/incidents", nil, &list, http.StatusOK)
		targets := map[string]bool{}
		for _, item := range list.Items {
			var inc struct {
				TenantID string `json:"tenant_id"`
				Signals  []struct {
					Kind   string `json:"kind"`
					Target string `json:"target"`
				} `json:"signals"`
			}
			tn.do(t, st, http.MethodGet, "/v1/incidents/"+item.ID, nil, &inc, http.StatusOK)
			for _, sig := range inc.Signals {
				if sig.Kind == "a2a.mesh.degraded" && inc.TenantID == tn.id {
					targets[sig.Target] = true
				}
			}
		}
		return targets
	}
	var redTargets map[string]bool
	shipped.Await(t, "red's mesh loss correlated into an incident", 60*time.Second, func() bool {
		redTargets = degradedTargets(red)
		return redTargets["site:red-east->site:red-dark"] && redTargets["site:red-west->site:red-dark"]
	})
	for target := range redTargets {
		if !strings.HasSuffix(target, "->site:red-dark") {
			t.Errorf("red's mesh incident names %s, which answered every probe", target)
		}
	}
	if got := degradedTargets(blue); len(got) != 0 {
		t.Errorf("blue holds mesh loss it never measured: %v", got)
	}

	// 3. Neither tenant sees, reads or starts anything of the other's.
	for _, e := range redEdges {
		if strings.HasPrefix(e.FromSite, "blue-") || strings.HasPrefix(e.ToSite, "blue-") || e.TenantID != red.id {
			t.Errorf("red's mesh holds %+v", e)
		}
	}
	var foreign meshReply
	red.do(t, st, http.MethodGet, "/v1/a2a/mesh?session_id="+blueStarted.Sessions[0].SessionID, nil, &foreign, http.StatusOK)
	if len(foreign.Topology) != 0 {
		t.Errorf("red read blue's mesh session: %+v", foreign.Topology)
	}
	if code, _ := st.Do(t, red.cookie, http.MethodPost, "/v1/a2a/mesh", blue.request()); code != http.StatusBadRequest {
		t.Errorf("red placed blue's agents in a mesh: %d", code)
	}
	for _, tn := range []*meshTenant{red, blue} {
		var audit struct {
			Items []struct {
				Action string `json:"action"`
			} `json:"items"`
		}
		tn.do(t, st, http.MethodGet, "/v1/audit?limit=50&action=a2a.mesh.start", nil, &audit, http.StatusOK)
		if len(audit.Items) != 1 {
			t.Errorf("%s's audit chain holds %d a2a.mesh.start events, want its own one", tn.name, len(audit.Items))
		}
	}

	// 4. The Topology page's site mesh card, in both themes.
	for _, theme := range []string{"light", "dark"} {
		testsupport.RenderUI(t, testsupport.RenderSpec{
			URL: st.BaseURL + "/ui/topology", Cookies: []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: red.cookie}},
			TrustCertFiles: st.TrustCerts(), CAFile: st.CAFile, Theme: theme, Accessibility: true,
			Expect: []string{"Site mesh measurements", "red-east", "red-west", "red-dark", "Healthy", "Degraded", "100%",
				"Round trip", "Jitter"},
			Absent:         []string{"blue-north", "blue-south"},
			ScreenshotName: "FX-48-F2-agent-mesh-" + theme, ScreenshotAt: "[data-site-mesh]",
		})
	}
}
