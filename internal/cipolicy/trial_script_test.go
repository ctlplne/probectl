// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// trialCopy puts the trial's script beside a stand-in for docker, a shell script, and runs it there.
func trialCopy(t *testing.T, docker, env string) (run func(args ...string) (string, error), envFile string) {
	t.Helper()
	root := t.TempDir()
	write := func(name, content string, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "trial.sh"))
	if err != nil {
		t.Fatal(err)
	}
	envFile = "deploy/compose/.env.eval"
	write("scripts/trial.sh", string(script), 0o700)
	write("bin/docker", docker, 0o700)
	write("bin/sleep", "#!/bin/sh\n", 0o700)
	write(envFile, env, 0o600)
	return func(args ...string) (string, error) {
		uiPort := "1"
		if len(args) > 0 {
			if port, ok := strings.CutPrefix(args[0], "ui-port="); ok {
				uiPort, args = port, args[1:]
			}
		}
		cmd := exec.Command("bash", append([]string{filepath.Join(root, "scripts", "trial.sh")}, args...)...)
		cmd.Env = append(os.Environ(), "PATH="+filepath.Join(root, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"),
			"PROBECTL_EVAL_UI_PORT="+uiPort, "PROBECTL_EVAL_DEX_PORT=2", "PROBECTL_EVAL_OTLP_PORT=3") // nobody listens there
		out, err := cmd.CombinedOutput()
		return string(out), err
	}, filepath.Join(root, envFile)
}

// TestAFirstStartShowsNoError: the first lines of a new trial used to hold a database error, because
// the script looked for an agent before there were tables. It went on, but a newcomer could not know.
func TestAFirstStartShowsNoError(t *testing.T) {
	run, _ := trialCopy(t, `#!/bin/sh
case "$*" in
*"ps --status running"*) echo postgres ;;
*"-d postgres"*) cat >/dev/null; echo '$2a$10$hash' ;;
*"-d probectl"*) cat >/dev/null; echo 'ERROR:  relation "agents" does not exist' >&2; exit 3 ;;
*" build "*) echo "building $*"; exit 9 ;;
esac
`, "")
	out, err := run()
	if err == nil || !strings.Contains(out, "building") {
		t.Fatalf("the start must get as far as the build: %v\n%s", err, out)
	}
	if strings.Contains(out, "ERROR") || strings.Contains(out, "agent-browser") {
		t.Fatalf("a first start shows an error, or adds an agent that nobody asked for:\n%s", out)
	}
}

// TestAStoppedTrialKeepsItsBrowserAgent: after stop and start the page tests stood still, because the
// script asked the database for the agent before the database ran.
func TestAStoppedTrialKeepsItsBrowserAgent(t *testing.T) {
	run, _ := trialCopy(t, `#!/bin/sh
case "$*" in
*" up -d --wait postgres"*) : > "$0.started" ;;
*"-d probectl"*) cat >/dev/null; if [ -f "$0.started" ]; then echo 0f3a; else exit 1; fi ;;
*" build "*) echo "building $*"; exit 9 ;;
esac
`, "DEX_DEMO_PASSWORD_HASH='made before'\n")
	out, _ := run()
	if !strings.Contains(out, "agent-hq agent-branch agent-browser") {
		t.Fatalf("a stopped trial with a browser agent starts without it:\n%s", out)
	}
}

// TestAFailedStartSaysWhatTheServerSaid: a control plane that refuses a setting stops again and again.
// What joins its network fails with it, and Docker's words for that came first and named no reason.
func TestAFailedStartSaysWhatTheServerSaid(t *testing.T) {
	const refusal = "PROBECTL_SIEM_CA_FILE must be a readable PEM bundle"
	run, _ := trialCopy(t, `#!/bin/sh
case "$*" in
"inspect "*) echo x >> "$0.restarts"; wc -l < "$0.restarts" ;;
*"ps --status running --services"*) echo postgres; echo control ;;
*"-d postgres"*) cat >/dev/null; echo '$2a$10$hash' ;;
*"-d probectl"*) cat >/dev/null ;;
*" logs "*) echo 'starting'; for _ in 1 2 3 4 5 6; do echo '`+refusal+`'; done ;;
*" up -d" | *" run "*) echo 'OCI runtime create failed' >&2; exit 1 ;;
esac
`, "")
	out, err := run()
	if err == nil || strings.Count(out, refusal) != 1 || !strings.Contains(out, "probectl did not start") {
		t.Fatalf("a start that fails must say why, once: %v\n%s", err, out)
	}
	if strings.Contains(out, "OCI runtime") {
		t.Fatalf("something was started that cannot join a control plane that keeps stopping:\n%s", out)
	}
}

// TestAPortOfTheTrialItselfIsNotTaken: right after a start that failed, the control plane was
// restarting and still held its port, and the script asked for another one.
func TestAPortOfTheTrialItselfIsNotTaken(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	for name, tc := range map[string]struct {
		restarting string
		taken      bool
	}{"somebody else's": {"", true}, "its own": {"0f3a", false}} {
		run, _ := trialCopy(t, `#!/bin/sh
case "$*" in
*"--status restarting -q control"*) echo `+tc.restarting+` ;;
*" build "*) exit 9 ;;
esac
`, "DEX_DEMO_PASSWORD_HASH='made before'\n")
		out, _ := run("ui-port=" + port)
		if got := strings.Contains(out, "port "+port+" is already in use"); got != tc.taken {
			t.Errorf("%s port, called taken: %t, want %t\n%s", name, got, tc.taken, out)
		}
	}
}

// TestRemovingTheTrialForgetsItsSampleSenders: the samples' IDs and tokens name rows of the
// trial's database. They used to outlive it in .env.eval, so the next trial reused identities its
// own database had never seen and refused everything the sample routers and laptop sent.
func TestRemovingTheTrialForgetsItsSampleSenders(t *testing.T) {
	kept := []string{"PROBECTL_EVAL_ENVELOPE_KEY='key'", "PROBECTL_TRIAL_PASSWORD='password'", "PROBECTL_TRIAL_SNMP_COMMUNITY='community'"}
	gone := []string{"PROBECTL_TRIAL_FLOW_ID='id'", "PROBECTL_TRIAL_DEVICE_ID='id'", "PROBECTL_TRIAL_LAPTOP_ID='id'",
		"PROBECTL_TRIAL_OTLP_TOKEN='token'", "PROBECTL_TRIAL_FLOW_TOKEN='token'", "PROBECTL_TRIAL_DEVICE_TOKEN='token'"}
	// This docker answers every question with "fine", and does nothing.
	run, env := trialCopy(t, "#!/bin/sh\nexit 0\n", strings.Join(append(append([]string{}, kept...), gone...), "\n")+"\n")
	if out, err := run("down"); err != nil {
		t.Fatalf("trial.sh down: %v\n%s", err, out)
	}
	after, err := os.ReadFile(env)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(after), strings.Join(kept, "\n")+"\n"; got != want {
		t.Fatalf("after down the file holds\n%s\nwant\n%s", got, want)
	}
	info, err := os.Stat(env)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the file with the trial's secrets must stay private to its owner: %v %v", info.Mode(), err)
	}
}
