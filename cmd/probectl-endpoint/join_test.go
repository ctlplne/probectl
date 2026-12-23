// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/endpoint"
)

const (
	joinTenant = "11111111-1111-4111-8111-111111111111"
	joinAgent  = "33333333-3333-4333-8333-333333333333"
)

var joinToken = "pjt_" + strings.Repeat("a", 64)

func joinTestDevice(t *testing.T, goos string) (joinDevice, *[][]string) {
	t.Helper()
	root := t.TempDir()
	program := filepath.Join(root, "Downloads", "probectl-endpoint")
	if err := os.MkdirAll(filepath.Dir(program), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, []byte("the program"), 0o755); err != nil {
		t.Fatal(err)
	}
	ran := &[][]string{}
	return joinDevice{goos: goos, config: filepath.Join(root, "config"), data: filepath.Join(root, "local"), home: root, program: program, uid: 501,
		run: func(name string, args ...string) error {
			*ran = append(*ran, append([]string{name}, args...))
			return nil
		}}, ran
}

// joinTestControl is a control plane that gives one device an identity.
func joinTestControl(t *testing.T) (server *httptest.Server, pin string, asked *map[string]string) {
	t.Helper()
	ca, err := crypto.GenerateCA("join fixture", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	asked = &map[string]string{}
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/enroll/agent" {
			return
		}
		if err := json.NewDecoder(r.Body).Decode(asked); err != nil {
			t.Error(err)
		}
		id := crypto.AgentSPIFFEID(joinTenant, joinAgent)
		cert, _, err := ca.SignCSR([]byte((*asked)["csr_pem"]), id, time.Hour)
		if err != nil {
			t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"spiffe_id": id, "cert_pem": string(cert), "ca_bundle": string(ca.CertPEM()), "not_after": time.Now().Add(time.Hour)})
	}))
	t.Cleanup(server.Close)
	return server, hex.EncodeToString(crypto.Hash(server.Certificate().Raw)), asked
}

func TestJoinSetsALaptopUpForItsUser(t *testing.T) {
	server, pin, asked := joinTestControl(t)
	device, ran := joinTestDevice(t, "darwin")
	arguments := []string{"--server", server.URL, "--ca-pin", pin, "--expected-tenant", joinTenant, "--name", `Ana's "laptop"`, "--target", "https://portal.example"}
	var said bytes.Buffer
	if err := runEndpointJoin(arguments, strings.NewReader(joinToken+"\n"), &said, device); err != nil {
		t.Fatal(err)
	}
	if (*asked)["token"] != joinToken || (*asked)["hostname"] != `Ana's "laptop"` || (*asked)["expected_tenant"] != joinTenant {
		t.Errorf("the control plane was asked %v", *asked)
	}
	config := filepath.Join(device.config, "probectl", "endpoint.yaml")
	cfg, err := endpoint.Load(config)
	if err != nil {
		t.Fatalf("the agent cannot read what join wrote: %v", err)
	}
	if cfg.TenantID != joinTenant || cfg.AgentID != `Ana's "laptop"` || !strings.HasSuffix(cfg.Control.Address, ":9443") ||
		cfg.Control.EnrollmentURL != server.URL || !slices.Equal(cfg.Targets, []string{"https://portal.example"}) {
		t.Errorf("the configuration is %+v", cfg)
	}
	identity, err := loadEndpointIdentity(cfg)
	if err != nil || identity == nil || identity.id.AgentID != joinAgent {
		t.Errorf("the identity is %+v, %v", identity, err)
	}
	kept, err := os.ReadFile(filepath.Join(device.data, "probectl", "probectl-endpoint"))
	if err != nil || string(kept) != "the program" {
		t.Errorf("the program was not kept: %q, %v", kept, err)
	}
	agent := filepath.Join(device.home, "Library", "LaunchAgents", "com.probectl.endpoint.user.plist")
	if want := [][]string{{"launchctl", "bootstrap", "gui/501", agent}}; !reflect.DeepEqual(*ran, want) {
		t.Errorf("it ran %v, want %v", *ran, want)
	}
	if strings.Contains(said.String(), joinToken) || !strings.Contains(said.String(), "To remove it: launchctl bootout") {
		t.Errorf("it said %s", said.String())
	}
	left := strings.NewReader(joinToken)
	if err := runEndpointJoin(arguments, left, &said, device); err == nil || !strings.Contains(err.Error(), "joined already") || left.Len() != len(joinToken) {
		t.Errorf("a second join: %v, and it left %d of the token", err, left.Len())
	}
}

func TestJoinRefusesBeforeItSpendsTheToken(t *testing.T) {
	server, pin, asked := joinTestControl(t)
	for name, c := range map[string]struct {
		arguments []string
		token     string
		say       string
	}{
		"another certificate":   {[]string{"--server", server.URL, "--ca-pin", strings.Repeat("0", 64), "--expected-tenant", joinTenant}, joinToken, "pin mismatch"},
		"an untrusted one":      {[]string{"--server", server.URL, "--expected-tenant", joinTenant}, joinToken, "reached or trusted"},
		"no transport security": {[]string{"--server", "http://control.example", "--expected-tenant", joinTenant}, joinToken, "https"},
		"no tenant":             {[]string{"--server", server.URL, "--ca-pin", pin}, joinToken, "--expected-tenant"},
		"a token as argument":   {[]string{"--server", server.URL, "--ca-pin", pin, "--expected-tenant", joinTenant, joinToken}, "", "standard input"},
		"no token":              {[]string{"--server", server.URL, "--ca-pin", pin, "--expected-tenant", joinTenant}, "", "join token"},
	} {
		device, ran := joinTestDevice(t, "linux")
		var said bytes.Buffer
		err := runEndpointJoin(c.arguments, strings.NewReader(c.token), &said, device)
		if err == nil || !strings.Contains(err.Error(), c.say) {
			t.Errorf("%s: %v, want %q", name, err, c.say)
		}
		if len(*asked) != 0 || len(*ran) != 0 {
			t.Errorf("%s: it asked for %v and ran %v", name, *asked, *ran)
		}
		if _, err := os.Stat(filepath.Join(device.config, "probectl", "endpoint.yaml")); err == nil {
			t.Errorf("%s: it left a configuration behind", name)
		}
	}
}

func TestEverySystemStartsTheAgentWithItsUser(t *testing.T) {
	windows := startAtSignIn(joinDevice{goos: "windows", config: `C:\Users\O'Neil\AppData\Roaming`}, `C:\Users\O'Neil\AppData\Local\probectl\probectl-endpoint.exe`)
	if len(windows.steps) != 2 || windows.steps[0][0] != "reg" || !strings.HasPrefix(windows.steps[0][2], `HKCU\`) {
		t.Errorf("Windows: %v", windows.steps)
	}
	if start := windows.steps[1][len(windows.steps[1])-1]; !strings.Contains(start, `'C:\Users\O''Neil\AppData\Local\probectl\probectl-endpoint.exe'`) || !strings.Contains(windows.steps[0][8], start) {
		t.Errorf("Windows starts %s and registers %s", start, windows.steps[0][8])
	}
	linux := startAtSignIn(joinDevice{goos: "linux", config: "/home/ana/.config"}, `/home/ana/.config/probectl/100% "it"`)
	unit := linux.files["/home/ana/.config/systemd/user/probectl-endpoint-user.service"]
	if !strings.Contains(unit, `ExecStart="/home/ana/.config/probectl/100%% \"it\"" --managed`) || linux.steps[1][3] != "--now" {
		t.Errorf("Linux: %s %v", unit, linux.steps)
	}
	mac := startAtSignIn(joinDevice{goos: "darwin", home: "/Users/a&b", uid: 1}, "/Users/a&b/p")
	if plist := mac.files["/Users/a&b/Library/LaunchAgents/com.probectl.endpoint.user.plist"]; !strings.Contains(plist, "<string>/Users/a&amp;b/p</string>") {
		t.Errorf("macOS: %s", plist)
	}
}
