// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/config"
)

// The whole life of a server is in scripts/one_server_drill.sh, which needs Docker. These tests are for what
// that drill would only show by chance, and they run anywhere.

const (
	composeAgents = "deploy/compose/agents.yml"
	composeServer = "deploy/compose/server.yml"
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

// serverDocker answers what a start asks before the stack comes up, and ends there.
const serverDocker = `
case "$*" in
"info -f"*) echo 8000000000 ;;
"image inspect -f"*) name="${@: -1}"; echo "${name%:*}@sha256:$(printf '%064d' 7)" ;;
"image inspect"* | "info"* | "compose version"* | "volume inspect"*) ;;
*"--entrypoint perl"*) cat >/dev/null; printf '%s' '$2b$12$abcdefghijklmnopqrstuuJ5l0PpVnZ8mR1p2q3r4s5t6u7v8w9xy' ;;
*"probectl_accounts:/v"*) cat > "$(dirname "$0")/../accounts.yaml" ;;
*" up -d"*) echo "starting: $*"; exit 9 ;;
*) ;;
esac
`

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
	compose := filepath.Join(dir, "probectl-server", "deploy", "compose")
	mounts := 0
	for _, file := range []string{composeBase, composeDurable, composeAgents, composeServer} {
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
	for _, own := range []string{".env", "accounts.tsv", "devices.env", "control.env"} {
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
