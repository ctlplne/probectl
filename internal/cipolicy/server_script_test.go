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
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/config"
)

// The whole life of a server is in scripts/one_server_drill.sh, which needs Docker. These tests are for what
// that drill would only show by chance, and they run anywhere.

const (
	composeAgents = "deploy/compose/agents.yml"
	composeServer = "deploy/compose/server.yml"
	composeMCP    = "deploy/compose/mcp.yml"
)

// serverCopy puts the server's script beside a stand-in for docker, a shell script, and runs it there.
func serverCopy(t *testing.T, docker string, settings map[string]string) (run func(args ...string) (string, error), folder string) {
	t.Helper()
	folder = t.TempDir()
	write := func(name, content string, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(folder, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("scripts/server.sh", readRepoFile(t, "scripts/server.sh"), 0o700)
	write("deploy/compose/release", "0.7.14\n", 0o600)
	write("bin/docker", "#!/bin/bash\n"+docker, 0o700)
	write("bin/sleep", "#!/bin/sh\n", 0o700)
	return func(args ...string) (string, error) {
		cmd := exec.Command("bash", append([]string{filepath.Join(folder, "scripts", "server.sh")}, args...)...)
		cmd.Env = append(os.Environ(), "PATH="+filepath.Join(folder, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"), "PROBECTL_IMAGE=")
		for key, value := range settings {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}, folder
}

// savedSettings reads the settings that the script wrote.
func savedSettings(t *testing.T, folder string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(folder, "deploy", "compose", ".env"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		m := regexp.MustCompile(`^([A-Z_]+)='([^']*)'$`).FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("Compose would read this line in another way: %q", line)
		}
		if _, twice := out[m[1]]; twice {
			t.Fatalf("%s is there twice", m[1])
		}
		out[m[1]] = m[2]
	}
	return out
}

// serverDocker answers what a start asks before the stack comes up, and ends there. It says that this
// server's own containers are there, so that nothing depends on which ports are free on this computer.
const serverDocker = `
case "$*" in
"compose -p probectl ps -q") echo 0123456789ab ;;
"info -f"*) echo 8000000000 ;;
"image inspect -f"*) name="${@: -1}"; echo "${name%:*}@sha256:$(printf '%064d' 7)" ;;
"image inspect"* | "info"* | "compose version"* | "volume inspect"*) ;;
*"--entrypoint perl"*) cat >/dev/null; printf '%s' '$2b$12$abcdefghijklmnopqrstuuJ5l0PpVnZ8mR1p2q3r4s5t6u7v8w9xy' ;;
*"probectl_accounts:/v"*) cat > "$(dirname "$0")/../accounts.yaml" ;;
*" up -d"*) echo "starting: $*"; exit 9 ;;
*) ;;
esac
`

// An administrator started the server while a colleague was starting it: each took the other's containers away, and both
// ended with an error (DPR-1475). The second one waits now, also a nightly backup during an update.
func TestASecondRunWaitsForTheFirst(t *testing.T) {
	run, folder := serverCopy(t, strings.Replace(serverDocker, `echo "starting: $*"; exit 9`, `echo "$PPID begins" >> "$(dirname "$0")/../order"; while [ ! -e "$(dirname "$0")/../go" ]; do /bin/sleep 0.05; done; echo "$PPID ends" >> "$(dirname "$0")/../order"; exit 9`, 1), nil)
	if err := os.WriteFile(filepath.Join(folder, "bin", "sleep"), []byte("#!/bin/sh\nexec /bin/sleep 0.05\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	order := func() []string {
		raw, _ := os.ReadFile(filepath.Join(folder, "order"))
		return strings.Fields(strings.ReplaceAll(string(raw), "\n", " "))
	}
	answers := make(chan string, 2)
	start := func() {
		out, _ := run("setup", "--name", "probectl.example.com", "--admin", "you@example.com")
		answers <- out
	}
	go start()
	for deadline := time.Now().Add(30 * time.Second); len(order()) < 2; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the first run does not get as far as the stack")
		}
	}
	go start()
	time.Sleep(time.Second)
	if got := order(); len(got) != 2 {
		t.Fatalf("the second run did not wait: %q", got)
	}
	if err := os.WriteFile(filepath.Join(folder, "go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	first, second := <-answers, <-answers
	if strings.Contains(first, "is at work here") || !strings.Contains(second, "is at work here. This one waits until it is done.") {
		t.Errorf("the first said\n%s\nand the second\n%s", first, second)
	}
	if got := order(); len(got) != 8 || got[0] != got[2] || got[4] != got[6] || got[1] != "begins" || got[3] != "ends" {
		t.Errorf("they ran as %q, want one after the other", got)
	}
	if _, err := os.Lstat(filepath.Join(folder, "deploy", "compose", ".env.running")); !os.IsNotExist(err) {
		t.Errorf("the lock is still there: %v", err)
	}
	// One that ended without a word, as at a power cut, holds nobody up.
	gone := exec.Command("true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(strconv.Itoa(gone.Process.Pid), filepath.Join(folder, "deploy", "compose", ".env.running")); err != nil {
		t.Fatal(err)
	}
	if out, _ := run("setup", "--name", "probectl.example.com", "--admin", "you@example.com"); strings.Contains(out, "is at work here") || len(order()) != 12 {
		t.Errorf("a run that is gone holds the next one up:\n%s", out)
	}
}

// TestAServersFirstStartMakesItsSecretsOnce: a second start with other keys could not read the data of the first.
func TestAServersFirstStartMakesItsSecretsOnce(t *testing.T) {
	run, folder := serverCopy(t, serverDocker, nil)
	out, _ := run("setup", "--name", "Probectl.Example.com", "--admin", "You@Example.com")
	if !strings.Contains(out, "starting: ") {
		t.Fatalf("the start does not get as far as the stack:\n%s", out)
	}
	for _, file := range []string{"probectl.yml", "probectl.prod.yml", "agents.yml", "server.yml"} {
		if !strings.Contains(out, "-f deploy/compose/"+file) {
			t.Errorf("the start leaves %s out:\n%s", file, out)
		}
	}
	envFile := filepath.Join(folder, "deploy", "compose", ".env")
	if info, err := os.Stat(envFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the secrets must be readable by their owner alone: %v, %v", info, err)
	}
	first := savedSettings(t, folder)
	for key, want := range map[string]string{
		"PROBECTL_SERVER_NAME": "probectl.example.com", "PROBECTL_SERVER_ADMIN": "you@example.com",
		"PROBECTL_OIDC_ISSUER": "https://probectl.example.com:5556/dex", "PROBECTL_OIDC_REDIRECT_URL": "https://probectl.example.com/auth/callback",
		"PROBECTL_IMAGE": "ghcr.io/ctlplne/probectl-control:0.7.14@sha256:" + strings.Repeat("0", 63) + "7",
	} {
		if first[key] != want {
			t.Errorf("%s = %q, want %q", key, first[key], want)
		}
	}
	// The files of the stack ask for these with ${NAME:?...}, and would not start without one of them.
	asked := map[string]bool{}
	for _, file := range []string{composeBase, composeDurable, composeAgents, composeServer} {
		for _, m := range regexp.MustCompile(`\$\{([A-Z_]+):\?`).FindAllStringSubmatch(readRepoFile(t, file), -1) {
			asked[m[1]] = true
		}
	}
	if len(asked) < 10 {
		t.Fatalf("only %d required settings were found, so the test reads the files wrongly", len(asked))
	}
	for name := range asked {
		if first[name] == "" {
			t.Errorf("the stack asks for %s, which a first start does not make", name)
		}
	}
	accounts, err := os.ReadFile(filepath.Join(folder, "accounts.yaml"))
	if err != nil || !strings.Contains(string(accounts), `email: "you@example.com"`) || !strings.Contains(string(accounts), `redirectURIs: ["https://probectl.example.com/auth/callback"]`) {
		t.Fatalf("the administrator has no account: %v\n%s", err, accounts)
	}

	_, _ = run()
	second := savedSettings(t, folder)
	for key, value := range first {
		if second[key] != value {
			t.Errorf("a second start changed %s", key)
		}
	}
}

// TestAServerNamesThePortThatIsTaken: Docker would say so too, halfway through and in its own words.
func TestAServerNamesThePortThatIsTaken(t *testing.T) {
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	_, port, err := net.SplitHostPort(other.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	nothingRuns := strings.Replace(serverDocker, "echo 0123456789ab", ":", 1)
	run, _ := serverCopy(t, nothingRuns, map[string]string{"PROBECTL_ACCOUNTS_PORT": port, "PROBECTL_HTTPS_PORT": port})
	out, err := run("setup", "--name", "probectl.example.com", "--admin", "you@example.com")
	if err == nil || strings.Contains(out, "starting: ") {
		t.Fatalf("it starts on a port that is taken:\n%s", out)
	}
	if !strings.Contains(out, "port "+port+" is already in use on this computer. Free it, or take another one") &&
		!strings.Contains(out, "port 9443, on which agents report, is already in use") { // by a probectl on this computer
		t.Fatalf("it does not say which port is taken:\n%s", out)
	}
}

// TestAServerRefusesAnswersThatCannotWork: each of these would come up and then be of no use to anybody, so it
// has to end before anything is written, with words that say what to do.
func TestAServerRefusesAnswersThatCannotWork(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"a name that only this computer knows", []string{"--name", "localhost", "--admin", "you@example.com"}, "other computers cannot reach 'localhost'"},
		{"a web address as the name", []string{"--name", "https://probectl.example.com", "--admin", "you@example.com"}, "is not a name of a computer"},
		{"no administrator", []string{"--name", "probectl.example.com"}, "--admin is missing"},
		{"a certificate without its key", []string{"--name", "probectl.example.com", "--admin", "you@example.com", "--cert", "/nowhere/x.crt"}, "--key is missing"},
		{"a sign-in service without encryption", []string{"--name", "probectl.example.com", "--admin", "you@example.com", "--issuer", "http://login.example.com"}, "has to start with https://"},
		{"a sign-in service without a client", []string{"--name", "probectl.example.com", "--admin", "you@example.com", "--issuer", "https://login.example.com"}, "--client-id is missing"},
		{"a sign-in service without its secret", []string{"--name", "probectl.example.com", "--admin", "you@example.com", "--issuer", "https://login.example.com", "--client-id", "probectl"}, "Set PROBECTL_OIDC_CLIENT_SECRET"},
		{"an answer nobody asked for", []string{"--nam", "probectl.example.com"}, "I do not know --nam"},
		{"an answer without its value", []string{"--name"}, "--name needs a value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, folder := serverCopy(t, serverDocker, nil)
			out, err := run(append([]string{"setup"}, tc.args...)...)
			if err == nil || !strings.Contains(out, tc.want) {
				t.Fatalf("want a refusal with %q, got %v:\n%s", tc.want, err, out)
			}
			if _, err := os.Stat(filepath.Join(folder, "deploy", "compose", ".env")); !os.IsNotExist(err) {
				t.Fatal("a refused answer left settings behind")
			}
		})
	}
}

// TestAServerUsesACompanysSignIn: with its client secret off the command line, which everybody on a computer sees.
func TestAServerUsesACompanysSignIn(t *testing.T) {
	run, folder := serverCopy(t, serverDocker+"\n", map[string]string{"PROBECTL_OIDC_CLIENT_SECRET": "from-the-company"})
	out, _ := run("setup", "--name", "probectl.example.com", "--admin", "you@example.com", "--issuer", "https://login.example.com/realms/corp/", "--client-id", "probectl")
	if !strings.Contains(out, "starting: ") || strings.Contains(out, "--profile accounts") {
		t.Fatalf("with a sign-in service of its own the server needs no accounts here:\n%s", out)
	}
	if strings.Contains(out, "from-the-company") {
		t.Fatalf("the client secret is on a command line or on the screen:\n%s", out)
	}
	got := savedSettings(t, folder)
	if got["PROBECTL_OIDC_ISSUER"] != "https://login.example.com/realms/corp" || got["PROBECTL_OIDC_CLIENT_SECRET"] != "from-the-company" || got["PROBECTL_OIDC_CLIENT_ID"] != "probectl" {
		t.Fatalf("the sign-in service was not taken over: %v", got)
	}
	if _, err := os.Stat(filepath.Join(folder, "accounts.yaml")); !os.IsNotExist(err) {
		t.Fatal("accounts were made although people sign in elsewhere")
	}
}

// TestAServerSendsMail: alerts by mail and the weekly report need a mail server, and the first server guide named
// neither the settings for it nor the file they belong to (DPR-1343).
func TestAServerSendsMail(t *testing.T) {
	docker := `case "$*" in
"compose version"*|"info"*) ;;
*"ps -q --status running control"*) echo c1 ;;
*"ps -aq control"*) echo c1 ;;
"inspect "*) echo "healthy 0" ;;
*"mcp-token"*) echo tok ;;
*"bootstrap-admin"*) echo "(user 11111111-1111-1111-1111-111111111111)" ;;
*"image inspect"*RepoDigests*) echo "ghcr.io/ctlplne/probectl@sha256:aa" ;;
*"test-channel"*) echo "$*" >> "$0.calls"; [ ! -e "$0.refuses" ] ;;
*" logs "*) echo '{"level":"WARN","msg":"alert delivery failed; skipping","type":"email","error":"the mail server mail.example.com:25 offers no encryption (STARTTLS), and probectl sends nothing without it"}' ;;
esac
`
	run, folder := serverCopy(t, docker, map[string]string{"PROBECTL_ALERT_SMTP_PASSWORD": "p w"})
	settings := filepath.Join(folder, "deploy", "compose", ".env")
	if err := os.WriteFile(settings, []byte("PROBECTL_SERVER_NAME='probectl.example.com'\nPROBECTL_SERVER_ADMIN='you@example.com'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(folder, "deploy", "compose", "control.env")
	if err := os.WriteFile(own, []byte("PROBECTL_LOG_LEVEL='debug'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := run("mail", "--server", "mail.example.com:465", "--from", "probectl@example.com", "--user", "robot")
	if err != nil || !strings.Contains(out, "on its way to you@example.com") {
		t.Fatalf("mail: %v\n%s", err, out)
	}
	raw, _ := os.ReadFile(own)
	for _, want := range []string{
		"PROBECTL_LOG_LEVEL='debug'", "PROBECTL_ALERT_SMTP_ADDR='mail.example.com:465'", "PROBECTL_ALERT_SMTP_TLS_MODE='implicit'",
		"PROBECTL_ALERT_SMTP_FROM='probectl@example.com'", "PROBECTL_ALERT_SMTP_USERNAME='robot'", "PROBECTL_ALERT_SMTP_PASSWORD='p w'",
	} {
		if !strings.Contains(string(raw), want+"\n") {
			t.Errorf("control.env lacks %s:\n%s", want, raw)
		}
	}
	if strings.Contains(out, "p w") {
		t.Errorf("the password was printed:\n%s", out)
	}
	if calls, _ := os.ReadFile(filepath.Join(folder, "bin", "docker.calls")); !strings.Contains(string(calls), `{"channel":{"type":"email","recipients":["you@example.com"]}}`) {
		t.Errorf("the message to try it out went elsewhere: %s", calls)
	}

	// A server that refuses says why, and a password of before is not kept for a server that wants none.
	if err := os.WriteFile(filepath.Join(folder, "bin", "docker.refuses"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = run("mail", "--server", "mail.example.com:25", "--from", "probectl@example.com")
	if err == nil || !strings.Contains(out, "offers no encryption (STARTTLS)") {
		t.Errorf("a refused message must say why: %v\n%s", err, out)
	}
	raw, _ = os.ReadFile(own)
	if !strings.Contains(string(raw), "PROBECTL_ALERT_SMTP_PASSWORD=''\n") || !strings.Contains(string(raw), "PROBECTL_ALERT_SMTP_TLS_MODE='starttls'\n") {
		t.Errorf("control.env after another server without a user:\n%s", raw)
	}
	// Without a reason in the log, it still ends with words and not with nothing.
	if err := os.WriteFile(filepath.Join(folder, "bin", "docker"), []byte("#!/bin/bash\n"+strings.Replace(docker, "alert delivery failed", "started", 1)), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := run("mail", "--server", "mail.example.com:25", "--from", "probectl@example.com"); err == nil || !strings.Contains(out, "the reason is in") {
		t.Errorf("a failure without a reason in the log: %v\n%s", err, out)
	}
	for _, wrong := range [][]string{{"--server", "mail server"}, {"--server", "mail.example.com", "--from", "probectl"}, {"--from"}} {
		if out, err := run(append([]string{"mail"}, wrong...)...); err == nil || !strings.Contains(out, "server: ") {
			t.Errorf("mail %q was taken: %v\n%s", wrong, err, out)
		}
	}
}

// TestAServerLetsAIApplicationsAsk: nobody edits a file for it, and off is off again. A file of the owner's own is
// started with the rest, and what shares the control plane's network is renewed together with it.
func TestAServerLetsAIApplicationsAsk(t *testing.T) {
	run, folder := serverCopy(t, `case "$*" in
"compose version"*|"info"*) ;;
*"ps -q --status running control"*) echo c1 ;;
*"ps -aq control"*) echo c1 ;;
"inspect "*) echo "healthy 0" ;;
*" up "*) echo "$*" >> "$0.calls" ;;
esac
`, map[string]string{"PROBECTL_MCP_PORT": "9555"})
	compose := filepath.Join(folder, "deploy", "compose")
	if err := os.WriteFile(filepath.Join(compose, ".env"), []byte("PROBECTL_SERVER_NAME='probectl.example.com'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	started := func() string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(folder, "bin", "docker.calls"))
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		return lines[len(lines)-1]
	}
	out, err := run("mcp", "on")
	if err != nil || !strings.Contains(out, "https://probectl.example.com:9555/") || !strings.Contains(out, "AI outside probectl") {
		t.Fatalf("mcp on: %v\n%s", err, out)
	}
	if got := savedSettings(t, folder); got["PROBECTL_SERVER_MCP"] != "on" || got["PROBECTL_MCP_PORT"] != "9555" {
		t.Errorf("saved: %v", got)
	}
	if call := started(); !strings.Contains(call, "-f deploy/compose/mcp.yml") || !strings.HasSuffix(call, "--no-deps control") {
		t.Errorf("started with %s", call)
	}
	if err := os.WriteFile(filepath.Join(compose, "own.yml"), []byte("services: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err = run("mcp", "off"); err != nil || !strings.Contains(out, "cannot ask") {
		t.Fatalf("mcp off: %v\n%s", err, out)
	}
	if call := started(); strings.Contains(call, "mcp.yml") || !strings.Contains(call, "-f deploy/compose/server.yml -f deploy/compose/own.yml") || strings.Contains(call, "--no-deps") {
		t.Errorf("without AI applications, and with a file of one's own, it started with %s", call)
	}
	// The program of one's own began before the control plane was started again. It holds on to a network that is gone.
	beside := `case "$*" in
"compose version"*|"info"*) ;;
*"ps -q --status running control"*|*"ps -q control"*|*"ps -aq control"*) echo c1 ;;
*"ps -aq"*) echo c1; echo mine; echo other ;;
"inspect -f {{.State.Health"*) echo "healthy 0" ;;
"inspect -f {{.HostConfig.NetworkMode}} mine") echo container:c1 ;;
"inspect -f {{.HostConfig.NetworkMode}}"*) echo probectl_probectl ;;
"inspect -f {{.State.StartedAt}} mine") echo 2026-12-27T01:00:00Z ;;
"inspect -f {{.State.StartedAt}} c1") echo 2026-12-27T01:00:05Z ;;
"restart "*) echo "$*" >> "$0.calls" ;;
esac
`
	if err := os.WriteFile(filepath.Join(folder, "bin", "docker"), []byte("#!/bin/bash\n"+beside), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err = run("mcp", "off"); err != nil || started() != "restart mine" {
		t.Errorf("what shares the network of the control plane was not started after it: %v, last %q\n%s", err, started(), out)
	}
	if out, err = run("mcp"); err == nil || !strings.Contains(out, "mcp on lets AI applications") {
		t.Errorf("mcp without a word: %v\n%s", err, out)
	}
}

// TestAServerTakesAListOfSignedOrigins: a company's own validator writes a new export every few minutes, and a timer
// hands it over. Only the first one may restart the server.
func TestAServerTakesAListOfSignedOrigins(t *testing.T) {
	docker := strings.Replace(serverDocker, `*" up -d"*)`, `*"probectl_controldata:/v"*) echo "$*" >> "$0.calls"; cat > "$0.list" ;;
*" up -d"*)`, 1)
	run, folder := serverCopy(t, docker, nil)
	writeServerFile(t, folder, ".env", "PROBECTL_SERVER_NAME='probectl.example.com'\nPROBECTL_SERVER_ADMIN='you@example.com'\nPROBECTL_SERVER_ISSUER='https://login.example.com'\n")
	own := writeServerFile(t, folder, "control.env", "PROBECTL_LOG_LEVEL='debug'\nPROBECTL_RPKI_LIST_ENABLED='true'\n")
	export := filepath.Join(folder, "export.json")
	hand := func(list, name string) (string, error) {
		t.Helper()
		if err := os.WriteFile(export, []byte(list), 0o600); err != nil {
			t.Fatal(err)
		}
		return run("signed-origins", name)
	}
	is := func(name, want string) {
		t.Helper()
		if raw, err := os.ReadFile(name); err != nil || string(raw) != want {
			t.Errorf("%s holds %q (%v), want %q", filepath.Base(name), raw, err, want)
		}
	}
	if out, err := hand("first", export); err == nil || !strings.Contains(out, "starting: ") { // the stand-in ends a start
		t.Fatalf("the first list did not start the server anew: %v\n%s", err, out)
	}
	is(filepath.Join(folder, "bin", "docker.list"), "first")
	is(own, "PROBECTL_LOG_LEVEL='debug'\nPROBECTL_FLOW_ENRICH_RPKI_FILE='/var/lib/probectl/signed-origins.json'\nPROBECTL_RPKI_LIST_ENABLED='false'\n")
	if out, err := hand("second", export); err != nil || out != "" {
		t.Errorf("a timer that hands over the next list gets %v, and a mail with %q", err, out)
	}
	is(filepath.Join(folder, "bin", "docker.list"), "second")
	if out, err := run("signed-origins", "off"); err == nil || !strings.Contains(out, "starting: ") {
		t.Errorf("without its list the server did not start anew: %v\n%s", err, out)
	}
	is(own, "PROBECTL_LOG_LEVEL='debug'\nPROBECTL_RPKI_LIST_ENABLED='false'\nPROBECTL_FLOW_ENRICH_RPKI_FILE=''\n")
	for want, args := range map[string][]string{"which file?": {"signed-origins"}, "cannot read none.json": {"signed-origins", "none.json"}} {
		if out, err := run(args...); err == nil || !strings.Contains(out, want) {
			t.Errorf("%q answers %v without %q:\n%s", args, err, want, out)
		}
	}
}

// writeServerFile puts a file beside the script's own ones.
func writeServerFile(t *testing.T, folder, name, content string) string {
	t.Helper()
	path := filepath.Join(folder, "deploy", "compose", name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestAServerNamesItsFirstAdministratorOnce: every start used to make that person an administrator again, also
// after somebody had taken the role away (DPR-1354). Running setup is a decision of whoever holds the server.
func TestAServerNamesItsFirstAdministratorOnce(t *testing.T) {
	docker := strings.Replace(serverDocker, `*" up -d"*) echo "starting: $*"; exit 9 ;;`, `*bootstrap-admin*) echo "$*" >> "$0.calls"; echo "(user 11111111-1111-1111-1111-111111111111)" ;;
*"ps -aq control"*) echo c1 ;;
"inspect "*) echo "healthy 0" ;;
*enroll-token*) echo pjt_x ;;
*register-collector*) cat >/dev/null; echo "agent_id: a1" ;;
*mcp-token*) echo tok ;;`, 1)
	run, folder := serverCopy(t, docker, nil)
	made := func() int {
		raw, _ := os.ReadFile(filepath.Join(folder, "bin", "docker.calls"))
		return strings.Count(string(raw), "bootstrap-admin")
	}
	for _, step := range []struct {
		args []string
		want int
	}{
		{[]string{"setup", "--name", "probectl.example.com", "--admin", "you@example.com"}, 1},
		{nil, 1},
		{nil, 1},
		{[]string{"setup", "--name", "probectl.example.com", "--admin", "you@example.com"}, 2},
		{[]string{"setup", "--name", "probectl.example.com", "--admin", "other@example.com"}, 3},
	} {
		if out, err := run(step.args...); err != nil || made() != step.want {
			t.Fatalf("%v: somebody was made an administrator %d times by now, want %d (%v)\n%s", step.args, made(), step.want, err, out)
		}
	}
	if got := savedSettings(t, folder)["PROBECTL_SERVER_ADMIN_ID"]; got != "11111111-1111-1111-1111-111111111111" {
		t.Errorf("the ID that the collectors and the command line go by is %q", got)
	}
}

// TestASecretStaysWithItsSignInService: the secret of the accounts on this server went to the company's service
// when nobody gave another one, and back (DPR-1358).
func TestASecretStaysWithItsSignInService(t *testing.T) {
	run, folder := serverCopy(t, serverDocker, nil)
	here := []string{"setup", "--name", "probectl.example.com", "--admin", "you@example.com"}
	company := append(append([]string{}, here...), "--issuer", "https://login.example.com", "--client-id", "probectl")
	_, _ = run(here...)
	own := savedSettings(t, folder)["PROBECTL_OIDC_CLIENT_SECRET"]
	if out, err := run(company...); err == nil || !strings.Contains(out, "the client secret is missing") {
		t.Fatalf("the secret of the accounts here was sent to the company's service: %v\n%s", err, out)
	}
	settings := writeServerFile(t, folder, ".env", "PROBECTL_SERVER_NAME='probectl.example.com'\nPROBECTL_SERVER_ISSUER='https://login.example.com'\nPROBECTL_OIDC_CLIENT_SECRET='of the company'\n")
	if out, _ := run(company...); !strings.Contains(out, "starting: ") || savedSettings(t, folder)["PROBECTL_OIDC_CLIENT_SECRET"] != "of the company" {
		t.Fatalf("the same service again needs its secret no second time:\n%s", out)
	}
	_, _ = run(here...)
	if got := savedSettings(t, folder)["PROBECTL_OIDC_CLIENT_SECRET"]; got == "of the company" || got == own || len(got) != 64 {
		raw, _ := os.ReadFile(settings)
		t.Fatalf("the accounts here use a secret of %d characters that is not their own:\n%s", len(got), raw)
	}
}

// TestAFailedDownloadChangesNothing: an update that could not download the new release wiped out what the server ran,
// and after it "server.sh mail" said "probectl did not start" beside a server that was running.
func TestAFailedDownloadChangesNothing(t *testing.T) {
	docker := strings.Replace(serverDocker, `"image inspect -f"*)`, `*"image inspect"*probectl-device-agent* | "pull"*) exit 1 ;;
"image inspect -f"*)`, 1)
	run, folder := serverCopy(t, docker, nil)
	runs := map[string]string{}
	settings := "PROBECTL_SERVER_NAME='probectl.example.com'\nPROBECTL_SERVER_ADMIN='you@example.com'\n"
	for _, key := range []string{"PROBECTL_IMAGE", "PROBECTL_FLOW_IMAGE", "PROBECTL_DEVICE_IMAGE"} {
		runs[key] = "ghcr.io/ctlplne/" + key + ":0.7.13@sha256:" + strings.Repeat("a", 64)
		settings += key + "='" + runs[key] + "'\n"
	}
	writeServerFile(t, folder, ".env", settings)
	if out, err := run(); err == nil || !strings.Contains(out, "could not download ghcr.io/ctlplne/probectl-device-agent:0.7.14. Check the connection") || strings.Contains(out, "starting: ") {
		t.Fatalf("a download that fails: %v\n%s", err, out)
	}
	now := savedSettings(t, folder)
	for key, want := range runs {
		if now[key] != want {
			t.Errorf("%s is %q after a failed update, and was %q", key, now[key], want)
		}
	}
}

// TestOneAccountIsOneAccount: a dot in an address stood for any character, and the login snmp took snmp-read with it.
func TestOneAccountIsOneAccount(t *testing.T) {
	docker := strings.Replace(serverDocker, `*" up -d"*)`, `*" ps -q --status running control"*) echo c1 ;;
*"restart accounts"*) ;;
*" up -d"*)`, 1)
	run, folder := serverCopy(t, docker, nil)
	writeServerFile(t, folder, ".env", "PROBECTL_SERVER_NAME='probectl.example.com'\nPROBECTL_ACCOUNTS_PORT='5556'\n")
	people := writeServerFile(t, folder, "accounts.tsv", "j.doe@example.com\t1\ta\njxdoe@example.com\t2\tb\nj_doe@example.com\t3\tc\n")
	if out, err := run("user", "remove", "J.Doe@example.com"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if raw, _ := os.ReadFile(people); string(raw) != "jxdoe@example.com\t2\tb\nj_doe@example.com\t3\tc\n" {
		t.Errorf("after one account was removed:\n%s", raw)
	}
	if out, err := run("user", "remove", "j.doe@example.com"); err == nil || !strings.Contains(out, "there is no account") {
		t.Errorf("an account that is not there: %v\n%s", err, out)
	}
	// Its two neighbors match the pattern "j.doe". A new password for nobody made a new account.
	if out, err := run("user", "password", "j.doe@example.com"); err == nil || !strings.Contains(out, "there is no account") {
		t.Errorf("a password for an account that is not there: %v\n%s", err, out)
	}
	if out, err := run("user", "password", "j_doe@example.com"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if raw, _ := os.ReadFile(people); strings.Count(string(raw), "\n") != 2 || !strings.Contains(string(raw), "jxdoe@example.com\t2\tb\n") || !strings.Contains(string(raw), "j_doe@example.com\t3\t$2b$") {
		t.Errorf("after one password was changed:\n%s", raw)
	}
}

// TestASecondFolderKeepsItsHandsOff: it has no keys to the data that is there, and made new ones (DPR-1358).
func TestASecondFolderKeepsItsHandsOff(t *testing.T) {
	docker := strings.Replace(serverDocker, `"info -f"*)`, `"volume ls"*pgdata*) echo probectl_pgdata ;;
"ps -a"*working_dir*) echo /opt/probectl-server/deploy/compose ;;
"info -f"*)`, 1)
	for _, args := range [][]string{nil, {"setup", "--name", "probectl.example.com", "--admin", "you@example.com"}} {
		run, folder := serverCopy(t, docker, nil)
		out, err := run(args...)
		if err == nil || !strings.Contains(out, "set up from /opt/probectl-server. Go on in that folder") {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		if _, err := os.Stat(filepath.Join(folder, "deploy", "compose", ".env")); !os.IsNotExist(err) {
			t.Fatal("it left settings of its own")
		}
	}
}

// TestACompanysCertificateLeadsToItsAuthority: agents and browsers have to be able to follow it, also after the next one.
func TestACompanysCertificateLeadsToItsAuthority(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl is needed to look at certificates")
	}
	// The stand-in runs what the script would run beside a volume in a folder of that name.
	docker := strings.Replace(serverDocker, `"info -f"*)`, `"run "*"probectl_front"*) for a in "$@"; do case "$a" in probectl_*:/v) v="$(cd "$(dirname "$0")/.." && pwd)/${a%:/v}" ;; esac; done; mkdir -p "$v"
  c="${@: -1}"; c="${c//\/v/$v}"; c="$(printf '%s' "$c" | sed 's/chown [0-9:]* [^;]*;//')"; bash -euo pipefail -c "$c" ;;
"info -f"*)`, 1)
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	shell := func(script string) {
		t.Helper()
		cmd := exec.Command("bash", "-ec", script)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	shell(`ca() { openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout "$1.key" -out "$1.csr" 2>/dev/null
  if [ "$2" = "$1" ]; then openssl x509 -req -in "$1.csr" -signkey "$1.key" -days 30 -extfile ext.ca -out "$1.crt" 2>/dev/null
  else openssl x509 -req -in "$1.csr" -CA "$2.crt" -CAkey "$2.key" -CAcreateserial -days 30 -extfile "$3" -out "$1.crt" 2>/dev/null; fi; }
echo 'basicConstraints=critical,CA:TRUE' > ext.ca; echo 'subjectAltName=DNS:probectl.example.com' > ext.leaf
ca root root; ca between root ext.ca; ca direct root ext.leaf; ca below between ext.leaf; ca other other
cat below.crt between.crt > chain.crt; cp below.key chain.key`)
	for _, tc := range []struct{ name, cert, ca, refused, sends string }{
		{"straight from the authority", "direct", "root", "", "direct root"},
		{"with what is between", "chain", "root", "", "chain root"},
		{"a chain from a public authority", "chain", "", "", "chain"},
		{"alone", "direct", "", "holds the certificate of this server alone", ""},
		{"without what is between", "below", "root", "does not lead to", ""},
		{"of another authority", "direct", "other", "does not lead to", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, folder := serverCopy(t, docker, nil)
			args := []string{"setup", "--name", "probectl.example.com", "--admin", "you@example.com", "--cert", at(tc.cert + ".crt"), "--key", at(tc.cert + ".key")}
			if tc.ca != "" {
				args = append(args, "--ca", at(tc.ca+".crt"))
			}
			out, _ := run(args...)
			sent, err := os.ReadFile(filepath.Join(folder, "probectl_front", "tls.crt"))
			if tc.refused != "" {
				if !strings.Contains(out, tc.refused) || err == nil {
					t.Fatalf("want a refusal with %q (%v):\n%s", tc.refused, err, out)
				}
				return
			}
			var want strings.Builder
			for _, name := range strings.Fields(tc.sends) {
				raw, _ := os.ReadFile(at(name + ".crt"))
				want.Write(raw)
			}
			if err != nil || strings.ReplaceAll(string(sent), "\n\n", "\n") != want.String() {
				t.Fatalf("agents and browsers get (%v)\n%s\nwant %s\n%s", err, sent, tc.sends, out)
			}
		})
	}
}

// TestPartsOfTwoBackupsDoNotMix: each part was sealed alone, so an old list of accounts could go into a new
// backup without the key (DPR-1356).
func TestPartsOfTwoBackupsDoNotMix(t *testing.T) {
	// Sealing is a letter in front here. That it holds is tested where it is made (internal/backup).
	docker := strings.Replace(serverDocker, `"info -f"*)`, `*backup-seal*) printf x; cat ;;
*backup-open*) IFS= read -r -n 1 first; [ "$first" = x ] || { echo "wrong key" >&2; exit 1; }; cat ;;
*pg_basebackup*) echo "users of $(cat "$(dirname "$0")/../when")" ;;
*clickhouse-client*) ;;
*"cat /backups/"*) echo flows ;;
*metrics-snapshot*) echo snap ;;
*" ps -q --status running control"*) echo c1 ;;
"run "*"-w /v"*) cat >/dev/null; tar -cf - -T /dev/null ;;
"run "*"probectl_promdata"*) echo measured ;;
"info -f"*)`, 1)
	run, folder := serverCopy(t, docker, map[string]string{"PROBECTL_ENVELOPE_KEY": "k"})
	settings := "PROBECTL_SERVER_NAME='probectl.example.com'\nPROBECTL_ENVELOPE_KEY='k'\nPROBECTL_IMAGE='probectl-control:0.7.14'\n"
	take := func(when string) string {
		t.Helper()
		writeServerFile(t, folder, ".env", settings+"PROBECTL_WHEN='"+when+"'\n")
		if err := os.WriteFile(filepath.Join(folder, "when"), []byte(when), 0o600); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(folder, "backups-"+when)
		if out, err := run("backup", target); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		found, _ := filepath.Glob(filepath.Join(target, "*.backup"))
		if len(found) != 1 {
			t.Fatalf("%s holds %v", target, found)
		}
		return found[0]
	}
	first, second := take("monday"), take("tuesday")
	if err := os.Remove(filepath.Join(folder, "deploy", "compose", ".env")); err != nil {
		t.Fatal(err)
	}
	mixed := filepath.Join(folder, "mixed.backup")
	mix := exec.Command("bash", "-ec", `mkdir a b; tar -C a -xf "$1"; tar -C b -xf "$2"; cp a/answers b/answers; tar -C b -cf "$3" about manifest settings events measurements folders answers`, "-", first, second, mixed)
	mix.Dir = t.TempDir()
	if out, err := mix.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err := run("restore", mixed)
	if err == nil || !strings.Contains(out, "a part of it comes from another one") {
		t.Fatalf("the accounts of monday went into the backup of tuesday: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(folder, "deploy", "compose", ".env")); !os.IsNotExist(err) {
		t.Fatal("the refused backup left settings behind")
	}
	if out, _ := run("restore", second); strings.Contains(out, "comes from another one") || !strings.Contains(out, "Restoring probectl.example.com as it was") {
		t.Fatalf("a whole backup is refused:\n%s", out)
	}
}

// TestAServersKeysGoToATerminalOnly: in a file or a log they would lie beside the backups that they open.
func TestAServersKeysGoToATerminalOnly(t *testing.T) {
	run, folder := serverCopy(t, serverDocker, nil)
	if out, _ := run("setup", "--name", "probectl.example.com", "--admin", "you@example.com"); !strings.Contains(out, "starting: ") {
		t.Fatalf("no server to ask:\n%s", out)
	}
	key := savedSettings(t, folder)["PROBECTL_ENVELOPE_KEY"]
	out, err := run("keys")
	if err == nil || strings.Contains(out, key) || !strings.Contains(out, "writes to a terminal only") {
		t.Fatalf("the keys went into a pipe: %v\n%s", err, out)
	}
}

// TestTheServerBundleHoldsAllThatItMounts: Docker makes an empty folder of a file that is missing, and the
// program that wanted the file fails with words that name neither.
func TestTheServerBundleHoldsAllThatItMounts(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command("bash", filepath.Join("..", "..", "scripts", "server_bundle.sh"), "v0.7.14", filepath.Join(dir, "server.tar.gz"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("server_bundle.sh: %v\n%s", err, out)
	}
	if out, err := exec.Command("tar", "-xzf", filepath.Join(dir, "server.tar.gz"), "-C", dir).CombinedOutput(); err != nil {
		t.Fatalf("the bundle does not open: %v\n%s", err, out)
	}
	// As a person starts it. Git did not know once that the script may be run, and every download would have ended here.
	out, err := exec.Command(filepath.Join(dir, "probectl-server", "server.sh"), "help").CombinedOutput()
	if err != nil {
		t.Fatalf("./server.sh help: %v\n%s", err, out)
	}
	for _, want := range []string{"server.sh backup", "server.sh mcp on", "--cert FILE", "--issuer URL --client-id ID", "PROBECTL_OIDC_CLIENT_SECRET", "docs/server-install.md\n"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("./server.sh help does not tell %q:\n%s", want, out)
		}
	}
	compose := filepath.Join(dir, "probectl-server", "deploy", "compose")
	mounts := 0
	for _, file := range []string{composeBase, composeDurable, composeAgents, composeServer, composeMCP} {
		raw, err := os.ReadFile(filepath.Join(compose, filepath.Base(file)))
		if err != nil {
			t.Fatalf("%s is not in the bundle: %v", file, err)
		}
		for _, m := range regexp.MustCompile(`(?m)["\s]\./([A-Za-z0-9_./-]+):/`).FindAllStringSubmatch(string(raw), -1) {
			mounts++
			if _, err := os.Stat(filepath.Join(compose, m[1])); err != nil {
				t.Errorf("%s mounts %s, which the bundle leaves out", filepath.Base(file), m[1])
			}
		}
	}
	if mounts < 10 {
		t.Fatalf("only %d mounts were found, so the test reads the files wrongly", mounts)
	}
	release, err := os.ReadFile(filepath.Join(compose, "release"))
	if err != nil || strings.TrimSpace(string(release)) != "0.7.14" {
		t.Fatalf("the bundle names the release %q, %v", release, err)
	}
	for _, own := range []string{".env", "accounts.tsv", "devices.env", "control.env", "own.yml"} {
		if _, err := os.Stat(filepath.Join(compose, own)); !os.IsNotExist(err) {
			t.Errorf("the bundle holds somebody's own %s", own)
		}
	}
}

// TestTheServersSettingsAreValid feeds the environment of the control plane, as the four files make it together,
// through the real loader: durable everywhere, one organization, nothing that needs an outside collector.
func TestTheServersSettingsAreValid(t *testing.T) {
	m := loadComposeModel(t, composeBase, composeDurable, composeAgents, composeServer)
	cfg, err := config.Load(composeControlGetenv(t, m))
	if err != nil {
		t.Fatalf("the control plane would refuse to start:\n%v", err)
	}
	if v := cfg.VolatileStores(); len(v) > 0 {
		t.Errorf("a restart would lose %v", v)
	}
	if cfg.DeploymentProfile != "single" || cfg.SIEMEnabled {
		t.Errorf("profile %q, SIEM %v: one organization needs neither tenants nor an outside collector", cfg.DeploymentProfile, cfg.SIEMEnabled)
	}
	for _, name := range []string{"postgres", "nats", "clickhouse", "prometheus"} {
		if ports := m.services[name].ports; len(ports) > 0 {
			t.Errorf("%s is open to the network: %v", name, ports)
		}
	}
	// AI applications get in on a port of their own, encrypted, and only when that was asked for.
	if cfg.MCPEnabled() {
		t.Error("it lets AI applications ask without being told to")
	}
	asked, err := config.Load(composeControlGetenv(t, loadComposeModel(t, composeBase, composeDurable, composeAgents, composeServer, composeMCP)))
	if err != nil || !asked.MCPEnabled() || asked.MCPTLSCertFile != cfg.TLSCertFile || asked.MCPTLSKeyFile != cfg.TLSKeyFile {
		t.Errorf("with mcp.yml: %v, enabled %v, certificate %q", err, asked != nil && asked.MCPEnabled(), asked.MCPTLSCertFile)
	}
	// A company's certificate does not name the parts inside, so their own ones must not depend on it.
	if mount := m.services["control"].mounts["/front"]; mount.source != "front" {
		t.Errorf("the certificate for people comes from %q", mount.source)
	}
	for name, service := range m.services {
		if name != "control" && name != "accounts" && service.mounts["/front"].source != "" {
			t.Errorf("%s uses the certificate that is meant for people and agents", name)
		}
	}
}
