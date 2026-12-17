// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const quickstartOwner = "postgres://owner:ownerpw@127.0.0.1:5432/probectl?sslmode=disable"

func TestQuickstartOptionsRefuseIncompleteInput(t *testing.T) {
	base := quickstartOptions{ownerURL: quickstartOwner, adminEmail: "admin@example.com", httpPort: 8443, agentPort: 9443}
	if _, err := base.validate(); err != nil {
		t.Fatalf("valid options refused: %v", err)
	}
	for name, mutate := range map[string]func(*quickstartOptions){
		"no database":    func(o *quickstartOptions) { o.ownerURL = "" },
		"not postgres":   func(o *quickstartOptions) { o.ownerURL = "mysql://u:p@h/db" },
		"no credentials": func(o *quickstartOptions) { o.ownerURL = "postgres://127.0.0.1/db" },
		"bad email":      func(o *quickstartOptions) { o.adminEmail = "admin" },
		"bad port":       func(o *quickstartOptions) { o.httpPort = 70000 },
		"partial oidc":   func(o *quickstartOptions) { o.oidcIssuer = "https://idp.example" },
		"plain-http oidc": func(o *quickstartOptions) {
			o.oidcIssuer, o.oidcClientID, o.oidcSecretRef = "http://idp", "c", "file:/s"
		},
	} {
		o := base
		mutate(&o)
		if _, err := o.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := o.validate(); err != nil && strings.Contains(err.Error(), "ownerpw") {
			t.Errorf("%s: the error echoes the database password", name)
		}
	}
}

func TestQuickstartAuthNeverWeakensARelease(t *testing.T) {
	o := quickstartOptions{httpPort: 8443, agentPort: 9443}
	if env := quickstartEnv(o, "/q", "postgres://r", "abc"); env["PROBECTL_AUTH_MODE"] != "session" || env["PROBECTL_SESSION_HMAC_KEY"] != "abc" || env["PROBECTL_DEV_AUTH_ACK"] != "" {
		t.Fatalf("a release build must serve real sessions: %v", env)
	}
	o.devAuth = true
	if env := quickstartEnv(o, "/q", "postgres://r", "abc"); env["PROBECTL_AUTH_MODE"] != "dev" || env["PROBECTL_HTTP_ADDR"] != "127.0.0.1:8443" {
		t.Fatalf("a dev build uses loopback dev sign-in: %v", env)
	}
	o.oidcIssuer, o.oidcClientID, o.oidcSecretRef = "https://idp.example", "probectl", "file:/s"
	env := quickstartEnv(o, "/q", "postgres://r", "abc")
	if env["PROBECTL_AUTH_MODE"] != "session" || env["PROBECTL_OIDC_REDIRECT_URL"] != "https://127.0.0.1:8443/auth/callback" {
		t.Fatalf("OIDC settings must select real sessions: %v", env)
	}
}

// The whole flow, with the subcommands and the database step faked: it runs
// the steps in order, keeps every secret on a rerun, and writes the token,
// join token, agent config and settings privately.
func TestQuickstartRunsTheStepsAndIsSafeToRerun(t *testing.T) {
	dir := t.TempDir()
	o := quickstartOptions{ownerURL: quickstartOwner, dir: dir, httpPort: 8443, agentPort: 9443, adminEmail: "admin@example.com"}
	var calls []string
	run := func(_ context.Context, env []string, args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		var dbURL string
		for _, kv := range env {
			if v, ok := strings.CutPrefix(kv, "PROBECTL_DATABASE_URL="); ok {
				dbURL = v
			}
		}
		switch args[0] {
		case "migrate", "agent-ca", "gen-cert":
			if !strings.Contains(dbURL, "owner:") {
				t.Errorf("%s must run as the database owner", args[0])
			}
		case "bootstrap-admin", "mcp-token", "enroll-token":
			if !strings.Contains(dbURL, "probectl_runtime:") {
				t.Errorf("%s must run as the runtime login", args[0])
			}
		}
		switch args[0] {
		case "bootstrap-admin":
			return `bound role "admin" to admin@example.com in tenant x (user 11111111-2222-4333-8444-555555555555, created)`, nil
		case "mcp-token":
			return "pmt_fake_token\n", nil
		case "enroll-token":
			return "enrollment token (shown ONCE):\n\n  pjt_fake_join\n\ntoken id: t\n", nil
		}
		return "", nil
	}
	var provisioned int
	provision := func(_ context.Context, owner, password string) error {
		provisioned++
		if !strings.Contains(owner, "owner:") || len(password) != 48 {
			t.Errorf("provision(%q, %d-char password)", owner, len(password))
		}
		return nil
	}
	var out bytes.Buffer
	if err := quickstart(context.Background(), o, run, provision, &out); err != nil {
		t.Fatal(err)
	}
	want := []string{"migrate", "agent-ca init", "gen-cert --if-missing", "agent-ca export", "bootstrap-admin", "mcp-token", "enroll-token"}
	for i, prefix := range want {
		if i >= len(calls) || !strings.HasPrefix(calls[i], prefix) {
			t.Fatalf("calls = %q, want them to start %q", calls, want)
		}
	}
	read := func(name string) string {
		t.Helper()
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s is %v, want 0600", name, info.Mode().Perm())
		}
		b, _ := os.ReadFile(filepath.Join(dir, name))
		return string(b)
	}
	if read("api-token") != "pmt_fake_token\n" || read("agent-join-token") != "pjt_fake_join\n" {
		t.Fatal("the API token and join token were not stored")
	}
	env := read("control.env")
	if !strings.Contains(env, "export PROBECTL_AUTH_MODE='session'") || !strings.Contains(env, "probectl_runtime:") || strings.Contains(env, "owner:ownerpw") {
		t.Fatalf("control.env must serve as the runtime login, never the owner:\n%s", env)
	}
	if !strings.Contains(read("agent.yml"), "token_file:") {
		t.Fatal("agent.yml does not enroll itself")
	}
	secrets := read("session.key") + read("runtime-db-password")

	calls = nil
	if err := quickstart(context.Background(), o, run, provision, &out); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if read("session.key")+read("runtime-db-password") != secrets {
		t.Fatal("a rerun replaced a secret")
	}
	for _, c := range calls {
		if strings.HasPrefix(c, "mcp-token") || strings.HasPrefix(c, "enroll-token") {
			t.Fatalf("a rerun minted another credential: %q", c)
		}
	}
	if provisioned != 2 {
		t.Fatalf("the runtime login is provisioned on every run (idempotently), got %d", provisioned)
	}
}
