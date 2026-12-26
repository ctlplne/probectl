// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/agent"
)

const joinTestToken = "pjt_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// joinTestHost is a machine under a temporary root. Its service joins as soon as
// it is started, if enrolls says so.
func joinTestHost(t *testing.T, enrolls bool) (joinHost, *[]string) {
	t.Helper()
	me, err := user.Current()
	if err != nil {
		t.Skip("no current user to own the files")
	}
	root := t.TempDir()
	var ran []string
	host := joinHost{
		configFile: filepath.Join(root, "etc", "agent.yaml"), stateDir: filepath.Join(root, "state"),
		dropInFile: filepath.Join(root, "etc", "unit.d", "path-tracing.conf"),
		service:    "probectl-agent", account: me.Username, admin: os.Getuid(), wait: 90 * time.Millisecond,
	}
	host.run = func(name string, args ...string) error {
		ran = append(ran, strings.Join(append([]string{name}, args...), " "))
		if !enrolls || args[0] != "restart" {
			return nil
		}
		// What the service does: read the token it was handed, then keep an identity.
		token, err := os.ReadFile(filepath.Join(host.stateDir, "join-token"))
		if err != nil || strings.TrimSpace(string(token)) != joinTestToken {
			return errors.New("the service cannot read the join token")
		}
		dir := filepath.Join(host.stateDir, "identity")
		return errors.Join(os.MkdirAll(dir, 0o700), os.WriteFile(filepath.Join(dir, agent.IdentityKeyFile), []byte("key"), 0o600),
			os.WriteFile(filepath.Join(dir, agent.IdentityCertFile), []byte("cert"), 0o600))
	}
	return host, &ran
}

func TestJoinSetsUpAndStartsTheAgent(t *testing.T) {
	host, ran := joinTestHost(t, true)
	if err := os.MkdirAll(filepath.Dir(host.configFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(host.configFile, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	args := []string{"--server", "https://control.example:8443", "--ca-pin", strings.Repeat("ab", 32), "--name", "edge-1", "--expected-tenant", "00000000-0000-4000-8000-000000000001", "--allow-private-targets"}
	if err := runJoin(args, strings.NewReader(joinTestToken+"\n"), &out, host); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Joined. The console shows it as edge-1") || strings.Contains(out.String(), "pjt_") {
		t.Fatalf("output = %q", out.String())
	}
	if want := []string{"systemctl daemon-reload", "systemctl enable probectl-agent", "systemctl restart probectl-agent"}; strings.Join(*ran, "; ") != strings.Join(want, "; ") {
		t.Fatalf("ran %q, want %q", *ran, want)
	}

	cfg, err := agent.Load(host.configFile)
	if err != nil {
		t.Fatal("the agent cannot read the config that join wrote:", err)
	}
	if cfg.ControlPlane.GRPCAddr != "control.example:9443" || cfg.Agent.Hostname != "edge-1" || cfg.Enroll.CAPin != strings.Repeat("ab", 32) ||
		cfg.Enroll.ExpectedTenant != "00000000-0000-4000-8000-000000000001" ||
		cfg.TLS.CAFile != filepath.Join(host.stateDir, "identity", agent.IdentityServerCAFile) || !cfg.Path.Enabled || !cfg.A2A.Enabled ||
		!cfg.TestSync.AllowPrivateTargets || !cfg.A2A.AllowPrivateTargets || cfg.Buffer.Dir != filepath.Join(host.stateDir, "buffer") {
		t.Fatalf("config = %+v", cfg)
	}
	for path, want := range map[string]string{host.configFile + ".before-join": "mine", host.dropInFile: pathTracingDropIn} {
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Fatalf("%s = %q, %v", path, got, err)
		}
	}
	if _, err := os.Stat(filepath.Join(host.stateDir, "join-token")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the join token is still on the disk")
	}
	// Then the computer restarts. Every agent that had joined this way stayed dead: it wanted the token once more.
	if token, err := cfg.JoinToken(); token != "" || err != nil {
		t.Fatalf("the agent does not start a second time: %q, %v", token, err)
	}

	if err := runJoin(args, strings.NewReader(joinTestToken), &out, host); err == nil || !strings.Contains(err.Error(), "joined already") {
		t.Fatalf("a second join: %v", err)
	}
}

func TestJoinSaysWhatIsMissing(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name    string
		enrolls bool
		change  func(*joinHost)
		args    []string
		token   string
		want    string
	}{
		{"no server", true, nil, []string{"--ca-pin", pin}, joinTestToken, "absolute https:// URL"},
		{"a plaintext server", true, nil, []string{"--server", "http://control.example:8443", "--ca-pin", pin}, joinTestToken, "plaintext"},
		{"the token on the command line", true, nil, []string{"--server", "https://control.example", "--ca-pin", pin, joinTestToken}, "", "never from the command line"},
		{"no token", true, nil, []string{"--server", "https://control.example", "--ca-pin", pin}, "", "token"},
		{"no package", true, func(h *joinHost) { h.account = "no-such-account-here" }, []string{"--server", "https://control.example", "--ca-pin", pin}, joinTestToken, "install the probectl-agent package first"},
		{"an agent that does not join", false, nil, []string{"--server", "https://control.example", "--ca-pin", pin}, joinTestToken, "journalctl -u probectl-agent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host, _ := joinTestHost(t, tc.enrolls)
			if tc.change != nil {
				tc.change(&host)
			}
			var out bytes.Buffer
			err := runJoin(tc.args, strings.NewReader(tc.token), &out, host)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error()+out.String(), joinTestToken) {
				t.Fatalf("error = %v, want %q and no token", err, tc.want)
			}
			if _, err := os.Stat(filepath.Join(host.stateDir, "join-token")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("a failed join left its token behind")
			}
		})
	}
	host, _ := joinTestHost(t, true)
	if err := runJoin([]string{"--server", "https://control.example", "--ca-pin", pin, "--path-tracing=false"}, strings.NewReader(joinTestToken), &bytes.Buffer{}, host); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(host.dropInFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the raw-socket permission was given although it was turned down")
	}
	if _, err := os.Stat(host.routesFile()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the agent takes routes although nobody asked for it")
	}
	cfg, err := agent.Load(host.configFile)
	if err != nil || cfg.TestSync.AllowPrivateTargets || cfg.A2A.AllowPrivateTargets {
		t.Fatalf("private targets are allowed without having been asked for (%v)", err)
	}
}
