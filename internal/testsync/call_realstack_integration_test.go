// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package testsync_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/canary"
	"github.com/ctlplne/probectl/internal/testspec"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// callAgent lets an agent place and answer calls on this machine, whose
// agents all live at the loopback address.
const callAgent = `a2a:
  advertise_host: "127.0.0.1"
test_sync:
  enabled: true
  interval: 2s
  allowed_types: [voice, icmp]
  allow_private_targets: true
`

// TestCallsBetweenAgentsRealStack is the receipt for a call test between two
// agents of a tenant, on the shipped control plane and agents: somebody makes
// it in the rendered console by choosing two agents, with nothing to set up at
// the far end, and reads how a call would sound.
//
// Two tenants share the machine. Each has an agent that calls and an agent
// that answers, on a port of its own. An agent answers only the calls that
// carry its own tenant's key, which reaches it in the signed test set and
// nowhere else, and only for as long as a test calls it.
func TestCallsBetweenAgentsRealStack(t *testing.T) {
	st := shipped.Start(t, shipped.Options{Name: "calls", TenantBand: 4, Env: map[string]string{
		"PROBECTL_TESTSYNC_SIGNING_KEY_FILE": filepath.Join(t.TempDir(), "testsync-signing-key.pem"),
	}})
	op := st.OnboardOperator(t, "root@msp-calls.example")
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	A := &callTenant{g9Tenant: g9Tenant{slug: "call-acme-" + run, name: "Call Acme", admin: "ada@acme.example"}}
	B := &callTenant{g9Tenant: g9Tenant{slug: "call-globex-" + run, name: "Call Globex", admin: "bob@globex.example"}}
	for _, tn := range []*callTenant{A, B} {
		tn.start(t, st, op)
	}

	// Tenant A's admin makes the test in the console. The answering agent is at a
	// private address: picking it is the permission, and the console says so.
	A.port, A.testName = testspec.DefaultVoicePort, fmt.Sprintf("Call from %s to %s", A.caller.name, A.answers.name)
	testsupport.RenderUI(t, testsupport.RenderSpec{
		URL:            st.BaseURL + "/ui/targets",
		Cookies:        []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: A.cookie}},
		TrustCertFiles: st.TrustCerts(), CAFile: st.CAFile, Accessibility: true,
		Expect: []string{"Targets & Tests"}, Absent: []string{B.caller.name, B.answers.name},
		Steps: []testsupport.RenderStep{
			// A list that is still empty has a button of the same name, as soon as it has loaded.
			{Click: "New test", Within: "[aria-label='Page actions']", Expect: []string{"Create test"}},
			{Select: `[role=dialog] select:has(option[value="voice"])`, Value: "voice"},
			{Select: `label:text-is("Call this agent") + div select`, Value: A.answers.id, Expect: []string{
				"The agent answers by itself", A.answers.name + " (127.0.0.1) is inside your network"}},
			// Of two agents, the other one calls: nothing is left to choose.
			{Click: "Create", Within: "[role=dialog]", Expect: []string{A.testName}},
		},
	})
	A.testID = A.findTest(t, st, A.testName)
	// Tenant B's is made with the CLI, on another port of the same machine.
	B.port, B.testName = freePort(t), "call "+run
	var made struct{ ID string }
	st.MustCLI(t, B.env(), &made, "test", "create", "--name", B.testName, "--type", testspec.AgentType,
		"--target", B.answers.id, "--interval", "10", "--param", testspec.SourceAgentsParam+"="+B.caller.id,
		"--param", testspec.MeasureParam+"="+testspec.MeasureVoice, "--param", testspec.VoicePortParam+"="+strconv.Itoa(B.port),
		"--param", "duration_seconds=1", "--param", canary.AllowPrivateParam+"=true")
	B.testID = made.ID

	for _, tn := range []*callTenant{A, B} {
		if !eventually(2*time.Minute, func() bool { return tn.latest(t, st)[tn.testID].Success }) {
			t.Fatalf("no answered call of %s within 2m: %+v", tn.slug, tn.latest(t, st)[tn.testID])
		}
		call := tn.latest(t, st)[tn.testID]
		if call.AgentID != tn.caller.id || call.Metrics["voice.mos"] < 3 || call.Metrics["voice.mos"] > 4.5 || call.Attributes["voice.codec"] != "g711" {
			t.Errorf("%s's call = %+v, want one from %s that sounds good", tn.slug, call, tn.caller.name)
		}
	}
	if _, leaked := A.latest(t, st)[B.testID]; leaked {
		t.Error("tenant A reads the result of tenant B's call")
	}
	testsupport.RenderUI(t, testsupport.RenderSpec{
		URL:            st.BaseURL + "/ui/targets",
		Cookies:        []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: A.cookie}},
		TrustCertFiles: st.TrustCerts(), CAFile: st.CAFile,
		Expect: []string{fmt.Sprintf("calls from %s to %s", A.caller.name, A.answers.name)}, Absent: []string{B.testName},
		Steps: []testsupport.RenderStep{
			{Click: "Actions for " + A.testName},
			{Click: "Results for " + A.testName, Role: "menuitem", Expect: []string{A.caller.name, "It would sound", "out of 5 (MOS)", "of 150 came back"}},
		},
	})

	// The key of one tenant opens nothing at the other's agent, although both
	// listen on the same machine.
	keyA, keyB := A.answers.callKey(t, st), B.answers.callKey(t, st)
	if len(keyA) != 32 || len(keyB) != 32 || bytes.Equal(keyA, keyB) {
		t.Fatalf("call keys of %d and %d bytes, equal %v; want two keys of 32", len(keyA), len(keyB), bytes.Equal(keyA, keyB))
	}
	for _, try := range []struct {
		name string
		port int
		key  []byte
		want bool
	}{
		{"tenant A's own", A.port, keyA, true},
		{"tenant B's own", B.port, keyB, true},
		{"tenant B's at tenant A's agent", A.port, keyB, false},
		{"tenant A's at tenant B's agent", B.port, keyA, false},
		{"none at tenant A's agent", A.port, nil, false},
	} {
		if got := answered(t, try.port, try.key); got != try.want {
			t.Errorf("a call with a key that is %s: answered %v, want %v", try.name, got, try.want)
		}
	}

	// Without the test there is nobody to answer, and the port is free again.
	if code, raw := st.Do(t, A.cookie, http.MethodDelete, "/v1/tests/"+A.testID, nil); code/100 != 2 {
		t.Fatalf("delete tenant A's test = %d %s", code, raw)
	}
	shipped.Await(t, "tenant A's agent giving its port back", time.Minute, func() bool {
		conn, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(A.port)))
		if err != nil {
			return false
		}
		return conn.Close() == nil
	})
}

type callParty struct{ id, name, identity string }

type callTenant struct {
	g9Tenant
	caller, answers callParty
	port            int
}

func (tn *callTenant) start(t *testing.T, st *shipped.Stack, operator string) {
	t.Helper()
	var row struct{ ID string }
	st.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": operator}, &row, "provider", "create-tenant", "--body",
		fmt.Sprintf(`{"slug":%q,"name":%q,"isolation_model":"pooled"}`, tn.slug, tn.name))
	tn.id = row.ID
	tn.cookie = st.SignIn(t, tn.id, tn.admin, tn.name)
	tn.token = st.APIToken(t, tn.cookie, "tenant.read", "test.read", "test.write", "test.allow_private", "agent.read")
	for role, party := range map[string]*callParty{"hq": &tn.caller, "branch": &tn.answers} {
		party.id, party.name = uuid(t), role+"-"+strings.ToLower(strings.Fields(tn.name)[1])
		party.identity = st.EnrollAgent(t, tn.id, party.id, party.name)
		st.StartAgent(t, party.identity, party.name, []string{"voice", "icmp"}, callAgent)
	}
	// The console names an agent with its address once it reported one.
	shipped.Await(t, tn.slug+"'s agents saying where they are", 90*time.Second, func() bool {
		var agents struct {
			Items []struct {
				Address string `json:"advertise_address"`
			} `json:"items"`
		}
		tn.get(t, st, "/v1/agents", &agents)
		return len(agents.Items) == 2 && agents.Items[0].Address == "127.0.0.1" && agents.Items[1].Address == "127.0.0.1"
	})
}

// callKey is the key in the signed test set that an agent verified and kept.
func (p callParty) callKey(t *testing.T, st *shipped.Stack) []byte {
	t.Helper()
	return (&g9Tenant{agentName: p.name, identity: p.identity}).persistedBundle(t, st).CallKey
}

// answered reports whether an agent answers a call to the port with this key.
func answered(t *testing.T, port int, key []byte) bool {
	t.Helper()
	c, err := canary.NewVoice(canary.Config{Target: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), Timeout: time.Second, CallKey: key,
		Params: map[string]string{canary.AllowPrivateParam: "true", "duration_seconds": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return res.Success
}

func freePort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).Port
}
