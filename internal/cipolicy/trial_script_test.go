// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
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

// releaseDocker stands in for docker: it writes down what it is asked for. has says whether the
// release's images are on this computer already.
func releaseDocker(has bool) string {
	inspect := "exit 1"
	if has {
		inspect = "exit 0"
	}
	return `#!/bin/sh
case "$*" in
"image inspect ghcr.io/"*) ` + inspect + ` ;;
"pull "* | "tag "*) echo "docker $*" ;;
*" build "*) echo "building $*"; exit 9 ;;
*" up -d control") echo "starting $*"; exit 9 ;;
esac
`
}

// TestATrialOfAReleaseDownloadsItsImages: a newcomer used to wait ten minutes and more while the trial
// compiled everything. A download of a release names it, and its finished images are fetched.
func TestATrialOfAReleaseDownloadsItsImages(t *testing.T) {
	const known = "DEX_DEMO_PASSWORD_HASH='made before'\nPROBECTL_TRIAL_METRICS_HASH='made before'\n"
	for name, tc := range map[string]struct {
		has   bool
		pulls int
	}{"the first time": {false, 3}, "again, perhaps without a connection": {true, 0}} {
		run, env := trialCopy(t, releaseDocker(tc.has), known)
		if err := os.WriteFile(filepath.Join(filepath.Dir(env), "release"), []byte("0.7.12\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, _ := run()
		if strings.Contains(out, "building") || !strings.Contains(out, "starting") {
			t.Fatalf("%s: the trial of a release must start without a build:\n%s", name, out)
		}
		if got := strings.Count(out, "docker pull -q ghcr.io/ctlplne/"); got != tc.pulls {
			t.Errorf("%s: %d downloads, want %d:\n%s", name, got, tc.pulls, out)
		}
		for _, part := range []string{"probectl-control", "probectl-ebpf-agent", "probectl-agent"} {
			if want := "docker tag ghcr.io/ctlplne/" + part + ":0.7.12 " + part + "-eval:dev"; !strings.Contains(out, want) {
				t.Errorf("%s: missing %q in\n%s", name, want, out)
			}
		}
	}
}

// TestTheTrialBundleHoldsAllThatItMounts: Docker makes an empty folder of a file that is missing, and
// the program that wanted the file fails with words that name neither.
func TestTheTrialBundleHoldsAllThatItMounts(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command("bash", filepath.Join("..", "..", "scripts", "trial_bundle.sh"), "v0.7.12", filepath.Join(dir, "trial.tar.gz"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("trial_bundle.sh: %v\n%s", err, out)
	}
	if out, err := exec.Command("tar", "-xzf", filepath.Join(dir, "trial.tar.gz"), "-C", dir).CombinedOutput(); err != nil {
		t.Fatalf("the bundle does not open: %v\n%s", err, out)
	}
	compose := filepath.Join(dir, "probectl-trial", "deploy", "compose")
	if release, err := os.ReadFile(filepath.Join(compose, "release")); err != nil || string(release) != "0.7.12\n" {
		t.Fatalf("the bundle must name its release: %q, %v", release, err)
	}
	script, err := os.ReadFile(filepath.Join(dir, "probectl-trial", "scripts", "trial.sh"))
	if err != nil {
		t.Fatal(err)
	}
	mount := regexp.MustCompile(`(?m)^[^#\n]*?["\s-](\.\.?/[A-Za-z0-9_./-]+):/`)
	mounts := 0
	for _, name := range regexp.MustCompile(`deploy/compose/([a-z-]+\.yml)`).FindAllStringSubmatch(string(script), -1) {
		raw, err := os.ReadFile(filepath.Join(compose, name[1]))
		if err != nil {
			t.Errorf("the script uses %s, which is not in the bundle", name[1])
			continue
		}
		for _, source := range mount.FindAllStringSubmatch(string(raw), -1) {
			if strings.Contains(source[1], "bgp") { // the analyzer of eval.yml, which the trial never starts
				continue
			}
			mounts++
			if _, err := os.Stat(filepath.Join(compose, source[1])); err != nil {
				t.Errorf("%s mounts %s, which is not in the bundle", name[1], source[1])
			}
		}
	}
	if mounts < 8 {
		t.Fatalf("found only %d mounted files; this test no longer reads the compose files", mounts)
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
`, "DEX_DEMO_PASSWORD_HASH='made before'\nPROBECTL_TRIAL_METRICS_HASH='made before'\n")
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

// TestAStepThatFailsUnforeseenNamesAWayOn: the first evaluator stood before one line of Docker's, with
// nothing that said what to do next (DPR-1341). A failure that the script explains itself needs no more.
func TestAStepThatFailsUnforeseenNamesAWayOn(t *testing.T) {
	const wayOn = "goes on where it stopped"
	run, _ := trialCopy(t, `#!/bin/sh
case "$*" in
*"ps --status running"*) echo postgres ;;
*"-d postgres"*) cat >/dev/null; echo '$2a$10$hash' ;;
*"-d probectl"*) cat >/dev/null ;;
"network inspect "*) echo ''; exit 1 ;;
*" build "*) echo 'network trial-hq not found' >&2; exit 1 ;;
esac
`, "")
	out, err := run()
	if err == nil || !strings.Contains(out, "network trial-hq not found") || !strings.Contains(out, wayOn) {
		t.Fatalf("a step that fails must name a way on: %v\n%s", err, out)
	}
	run, _ = trialCopy(t, "#!/bin/sh\nexit 1\n", "")
	if out, err := run(); err == nil || !strings.Contains(out, "not running") || strings.Contains(out, wayOn) {
		t.Fatalf("a failure that is explained needs no second explanation: %v\n%s", err, out)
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
`, "DEX_DEMO_PASSWORD_HASH='made before'\nPROBECTL_TRIAL_METRICS_HASH='made before'\n")
		out, _ := run("ui-port=" + port)
		if got := strings.Contains(out, "port "+port+" is already in use"); got != tc.taken {
			t.Errorf("%s port, called taken: %t, want %t\n%s", name, got, tc.taken, out)
		}
	}
}

// TestASecondDownloadGoesOnWithTheTrial: the same two lines, run in another folder, made keys of their own.
// The control plane could not open the first trial's data with them, said "message authentication failed",
// and the first trial was down as well.
func TestASecondDownloadGoesOnWithTheTrial(t *testing.T) {
	const key = "PROBECTL_EVAL_ENVELOPE_KEY="
	for name, tc := range map[string]struct {
		here, there string // the keys in this folder, and in the one that started the trial
		later       string // the keys in a folder that went on with it
		args        []string
		want        string // the key that this folder ends with
		refused     bool
	}{
		"a new folder":                   {there: "first", want: "first"},
		"a folder with keys of its own":  {here: "old", there: "first", want: "first"},
		"the folder was moved":           {here: "first", want: "first"},
		"a third folder":                 {later: "first", want: "first"},
		"one that tried with other keys": {there: "first", later: "wrong", want: "first"},
		"the first folder is gone":       {refused: true},
		"removing it needs no keys":      {here: "old", there: "first", args: []string{"down"}, want: "old"},
	} {
		first, later := filepath.Join(t.TempDir(), "my trial", "deploy", "compose"), filepath.Join(t.TempDir(), "deploy", "compose")
		for folder, kept := range map[string]string{first: tc.there, later: tc.later} {
			if kept == "" {
				continue // that folder is gone
			}
			if err := os.MkdirAll(folder, 0o700); err != nil {
				t.Fatal(err)
			}
			for file, content := range map[string]string{".env.eval": key + "'" + kept + "'\n", "trial.env": "PROBECTL_LOG_LEVEL=debug\n"} {
				if err := os.WriteFile(filepath.Join(folder, file), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		here := ""
		if tc.here != "" {
			here = key + "'" + tc.here + "'\n"
		}
		run, env := trialCopy(t, `#!/bin/sh
case "$*" in
"ps -a "*"service=postgres"*) echo '`+first+`' ;;
"ps -a "*) echo '`+first+`'; echo '`+later+`' ;;
"volume ls "*pgdata*) echo probectl-eval_pgdata ;;
*" build "*) echo "building"; exit 9 ;;
*"-d postgres"*) cat >/dev/null; echo '$2a$10$hash' ;;
esac
`, here)
		out, _ := run(tc.args...)
		after, err := os.ReadFile(env)
		if err != nil {
			t.Fatal(err)
		}
		if tc.refused {
			if !strings.Contains(out, first) || !strings.Contains(out, "trial.sh down") || strings.Contains(string(after), key) || strings.Contains(out, "building") {
				t.Errorf("%s: it must say where the keys were and how to start again, and change nothing:\n%s", name, out)
			}
			continue
		}
		if got := strings.Count(string(after), key); got != 1 || !strings.Contains(string(after), key+"'"+tc.want+"'") {
			t.Errorf("%s: this folder has the keys\n%s\nwant %s\n%s", name, after, tc.want, out)
		}
		if tc.args == nil && !strings.Contains(out, "building") {
			t.Errorf("%s: the trial does not start:\n%s", name, out)
		}
		_, err = os.Stat(filepath.Join(filepath.Dir(env), "trial.env"))
		if took := err == nil; took != (tc.there+tc.later != "" && tc.args == nil) {
			t.Errorf("%s: took the settings along: %t\n%s", name, took, out)
		}
	}
}

// TestTheTrialShowsItsPasswordInATerminal: it named the hidden file that holds the password, in a terminal too,
// because the question whether there is a terminal was asked where the output is always a pipe.
func TestTheTrialShowsItsPasswordInATerminal(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 opens the terminal of this test: %v", err)
	}
	// This docker says yes to everything, and answers what the script reads.
	run, env := trialCopy(t, `#!/bin/sh
case "$*" in
*"ps --status running --services"*) echo postgres; echo control ;;
*"-d probectl"*) [ -t 0 ] || cat >/dev/null; echo 0f3a0000-0000-4000-8000-000000000001 ;;
*" bootstrap-admin "*) echo "bound (user 0f3a0000-0000-4000-8000-000000000001)" ;;
*curl*) [ -t 0 ] || cat >/dev/null; echo '"result_id" "revision":1' ;;
esac
`, "DEX_DEMO_PASSWORD_HASH='made before'\nPROBECTL_TRIAL_METRICS_HASH='made before'\nPROBECTL_TRIAL_PASSWORD='shown-to-a-person'\n")
	if err := os.WriteFile(filepath.Join(filepath.Dir(env), "release"), []byte("0.7.13\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := run()
	if err != nil || strings.Contains(out, "shown-to-a-person") || !strings.Contains(out, "PROBECTL_TRIAL_PASSWORD in "+env) {
		t.Fatalf("into a file it must name the file that holds the password, by its full path: %v\n%s", err, out)
	}
	script := filepath.Join(filepath.Dir(env), "..", "..", "scripts", "trial.sh")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-c", "import os, pty, sys\nsys.exit(os.waitstatus_to_exitcode(pty.spawn(['bash', sys.argv[1]])))", script)
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(filepath.Dir(env), "..", "..", "bin")+string(os.PathListSeparator)+os.Getenv("PATH"),
		"PROBECTL_EVAL_UI_PORT=1", "PROBECTL_EVAL_DEX_PORT=2", "PROBECTL_EVAL_OTLP_PORT=3")
	shown, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(shown), "Password   shown-to-a-person") {
		t.Fatalf("in a terminal it must show the password: %v\n%s", err, shown)
	}
}

// TestAnUpdateMakesTheSitesAnew: when a network changes, Compose makes it again under the running containers and gives
// them other addresses. After an update to routed networks no site would have found the other (DPR-1312).
func TestAnUpdateMakesTheSitesAnew(t *testing.T) {
	for mode, removed := range map[string]bool{"": true, "routed": false, "missing": false} {
		answer := "echo '" + mode + "'"
		if mode == "missing" {
			answer = "echo; exit 1" // as Docker does: an empty line first. v0.7.13 took it for a network, and no new trial started
		}
		run, _ := trialCopy(t, `#!/bin/sh
case "$*" in
"network inspect "*) `+answer+` ;;
"ps -aq --filter network=probectl-eval_trial-hq") echo site-1; echo site-2 ;;
"rm "* | "network rm "*) echo "docker $*" >> "$0.gone" ;;
*" up -d control") cat "$0.gone" 2>/dev/null; echo "starting"; exit 9 ;;
esac
`, "DEX_DEMO_PASSWORD_HASH='made before'\nPROBECTL_TRIAL_METRICS_HASH='made before'\n")
		out, _ := run()
		if !strings.Contains(out, "starting") {
			t.Fatalf("mode %q: the trial does not start:\n%s", mode, out)
		}
		for _, gone := range []string{"docker rm -f site-1 site-2", "docker network rm probectl-eval_trial-hq", "docker network rm probectl-eval_trial-branch", "docker network rm probectl-eval_trial-wan"} {
			if strings.Contains(out, gone) != removed {
				t.Errorf("mode %q: %q, want done %t:\n%s", mode, gone, removed, out)
			}
		}
	}
}

// TestTheTrialJobHasEveryImageOfTheTrial: CI starts the trial on the images of its own build, under the names of a
// release that does not exist yet. An image that the job forgets cannot be downloaded from anywhere.
func TestTheTrialJobHasEveryImageOfTheTrial(t *testing.T) {
	_, job, found := strings.Cut(readWorkflow(t, "ci.yml"), "\n  trial:\n")
	job, _, ends := strings.Cut(job, "\n  first-data:\n")
	if !found || !ends {
		t.Fatal("ci.yml has no trial job before first-data")
	}
	loop := regexp.MustCompile(`for component in ([a-z -]+); do`).FindStringSubmatch(job)
	if loop == nil {
		t.Fatal("the trial job loads no images")
	}
	loaded := strings.Fields(loop[1])
	asked := regexp.MustCompile(`(?m)^\s*(?:.*\|\| )?download (probectl[a-z -]*)$`).FindAllStringSubmatch(readRepoFile(t, "scripts", "trial.sh"), -1)
	if len(asked) < 3 {
		t.Fatalf("found only %d downloads in trial.sh", len(asked))
	}
	for _, line := range asked {
		for _, image := range strings.Fields(line[1]) {
			if image != "probectl-browser-agent" && !slices.Contains(loaded, image) { // that one comes with "trial.sh browser" only
				t.Errorf("trial.sh downloads %s, and the trial job of ci.yml does not load it", image)
			}
		}
	}
}

// TestTheTrialsSitesAreRouted: from Docker 28 on, two sites that routers join cannot reach each other where the
// kernel filters what crosses a bridge, unless their networks say that they are routed (DPR-1312).
func TestTheTrialsSitesAreRouted(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", "trial.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Networks map[string]struct {
			DriverOpts map[string]string `yaml:"driver_opts"`
		} `yaml:"networks"`
	}
	if err := yaml.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	sites := 0
	for name, network := range file.Networks {
		if !strings.HasPrefix(name, "trial-") {
			continue
		}
		sites++
		if got := network.DriverOpts["com.docker.network.bridge.gateway_mode_ipv4"]; got != "routed" {
			t.Errorf("the network %s has the gateway mode %q, want routed", name, got)
		}
	}
	if sites != 3 {
		t.Errorf("found %d networks of the sites, want 3", sites)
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

// TestTheTrialIsRenderedFromTheFilesItStarts: a file that changes another file's service renders only beside
// it, so the check of the compose files reads the set that trial.sh starts, in the same order.
func TestTheTrialIsRenderedFromTheFilesItStarts(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", "scripts", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	var started []string
	script := read("trial.sh")
	for _, line := range regexp.MustCompile(`(?m)^(?:base|stack)=\(.*$`).FindAllString(script, -1) {
		for _, file := range regexp.MustCompile(`-f deploy/compose/(\S+\.yml)`).FindAllStringSubmatch(line, -1) {
			started = append(started, file[1])
		}
	}
	rendered := regexp.MustCompile(`(?m)^\s+trial\.yml\) echo (.*) ;;$`).FindStringSubmatch(read("check_compose_render.sh"))
	if len(started) < 2 || rendered == nil {
		t.Fatalf("the trial starts %v, and the check renders %q", started, rendered)
	}
	if got, want := rendered[1]+" trial.yml", strings.Join(started, " "); got != want {
		t.Errorf("the check renders %q, and the trial starts %q", got, want)
	}
}

// TestTheTrialFindsAPortForAgents: the console's own command for one more agent ended in "connection refused",
// because the trial opened no port for agents. Many computers have something on 9443 already, and nobody types
// this port, so the script takes the next free one instead of stopping.
func TestTheTrialFindsAPortForAgents(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	port := taken.Addr().(*net.TCPAddr).Port
	const stopped = `#!/bin/sh
case "$*" in *" build "*) exit 9 ;; esac
`
	saved := func(env string) int {
		t.Helper()
		found := regexp.MustCompile(`(?m)^PROBECTL_EVAL_AGENT_PORT='(\d+)'$`).FindAllStringSubmatch(env, -1)
		if len(found) == 0 {
			t.Fatalf("no port for agents is kept:\n%s", env)
		}
		number, err := strconv.Atoi(found[len(found)-1][1])
		if err != nil {
			t.Fatal(err)
		}
		return number
	}
	t.Setenv("PROBECTL_EVAL_AGENT_PORT", strconv.Itoa(port))
	run, envFile := trialCopy(t, stopped, "")
	_, _ = run()
	env, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := saved(string(env)); got <= port || got > port+50 {
		t.Errorf("port %d is taken, and the trial keeps %d", port, got)
	}

	compose, err := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", "trial.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{`- "127.0.0.1:${PROBECTL_EVAL_AGENT_PORT:-9443}:9443"`, `PROBECTL_AGENT_PUBLIC_PORT: "${PROBECTL_EVAL_AGENT_PORT:-9443}"`} {
		if !strings.Contains(string(compose), line) {
			t.Errorf("trial.yml has no line %s", line)
		}
	}
}
