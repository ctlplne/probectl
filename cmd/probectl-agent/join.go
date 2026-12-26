// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/agent"
)

// joinHost is the machine that `join` sets up. Tests give it another root.
type joinHost struct {
	configFile string
	stateDir   string
	dropInFile string // gives the packaged unit the raw-socket permission
	service    string
	account    string // owns the state directory and reads the join token
	admin      int    // the user ID that owns the configuration
	run        func(name string, args ...string) error
	wait       time.Duration
}

func packagedHost() joinHost {
	return joinHost{
		configFile: "/etc/probectl/agent.yaml", stateDir: agent.DefaultStateDir,
		dropInFile: "/etc/systemd/system/probectl-agent.service.d/path-tracing.conf",
		service:    "probectl-agent", account: "probectl-agent", wait: 90 * time.Second,
		run: func(name string, args ...string) error {
			out, err := exec.Command(name, args...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			}
			return nil
		},
	}
}

const pathTracingDropIn = `# Written by "probectl-agent join". Tracing the way to a target needs raw sockets,
# and nothing else that this permission gives. Delete this file and restart the
# agent to go without: it then sees the destination, not the hops on the way.
[Service]
CapabilityBoundingSet=CAP_NET_RAW
AmbientCapabilities=CAP_NET_RAW
`

// runJoin sets up the packaged agent in one step:
//
//	probectl-agent join --server https://control:8443 --ca-pin <sha256> --name edge-1
//
// with the one-time join token on standard input, so that no process list shows
// it. It writes the config, hands the token to the service and starts it; the
// service enrolls as its own account and drops the token.
func runJoin(args []string, stdin io.Reader, stdout io.Writer, host joinHost) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	server := fs.String("server", "", "control-plane address (https://host:8443)")
	grpcAddr := fs.String("grpc-addr", "", "the control plane's agent address, when it is not the same host on port "+agent.DefaultGRPCPort)
	caPin := fs.String("ca-pin", "", "SHA-256 of the control plane's certificate; leave it out when this system already trusts the certificate")
	tenant := fs.String("expected-tenant", "", "refuse a token that belongs to another tenant than this UUID")
	name := fs.String("name", "", "what the console calls this agent (default: this host's name)")
	private := fs.Bool("allow-private-targets", false, "let tests from the console reach private addresses from here; only where you run both ends")
	trace := fs.Bool("path-tracing", true, "give the service the raw-socket permission that tracing the way to a target needs")
	routes := fs.Bool("routes", false, "take the routes of the BGP router on this computer, on "+agent.DefaultRoutesListen)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("join: the token is read from standard input, never from the command line")
	}
	cfg, err := agent.JoinConfig(agent.JoinOptions{Server: *server, GRPCAddr: *grpcAddr, StateDir: host.stateDir, Hostname: *name, CAPin: *caPin, ExpectedTenant: *tenant, AllowPrivateTargets: *private})
	if err != nil {
		return fmt.Errorf("join: %w", err)
	}
	if _, err := os.Stat(cfg.TLS.CertFile); err == nil {
		return fmt.Errorf("join: this host has joined already. To join another control plane, stop %s, remove %s and run this again", host.service, filepath.Dir(cfg.TLS.CertFile))
	}
	token, err := agent.ReadEnrollmentToken(stdin)
	if err != nil {
		return err
	}
	uid, gid, err := accountIDs(host.account)
	if err != nil {
		return err
	}
	tokenFile := filepath.Join(host.stateDir, "join-token")
	if err := keepOldConfig(host.configFile); err != nil {
		return err
	}
	for _, file := range []struct {
		path, content string
		mode          os.FileMode
		uid           int
	}{
		{host.configFile, joinConfigYAML(cfg, tokenFile), 0o640, host.admin},
		{tokenFile, token + "\n", 0o600, uid},
		{host.dropInFile, pathTracingDropIn, 0o644, host.admin},
		{host.routesFile(), routesDropIn(agent.DefaultRoutesListen), 0o644, host.admin},
	} {
		if file.path == host.dropInFile && !*trace || file.path == host.routesFile() && !*routes {
			continue
		}
		if err := writeOwned(file.path, file.content, file.mode, file.uid, gid); err != nil {
			return err
		}
	}
	defer os.Remove(tokenFile)
	if err := host.restart(); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Started", host.service+". Waiting for it to join", *server, "...")
	for deadline := time.Now().Add(host.wait); time.Now().Before(deadline); time.Sleep(host.wait / 90) {
		if _, err := os.Stat(cfg.TLS.CertFile); err == nil {
			fmt.Fprintln(stdout, "Joined. The console shows it as", cfg.Agent.Hostname, "within a minute.")
			if *routes {
				tellTheRouter(stdout, agent.DefaultRoutesListen)
			}
			return nil
		}
	}
	return fmt.Errorf("join: %s has not joined. Its log says why: journalctl -u %s -n 20", host.service, host.service)
}

// restart starts the service with what is in its files now, and with the computer from then on.
func (h joinHost) restart() error {
	for _, step := range [][]string{{"daemon-reload"}, {"enable", h.service}, {"restart", h.service}} {
		if err := h.run("systemctl", step...); err != nil {
			return err
		}
	}
	return nil
}

// joinConfigYAML writes only what this host needs told; the rest is defaults.
func joinConfigYAML(cfg *agent.Config, tokenFile string) string {
	hostname := cfg.Agent.Hostname
	if hostname == "" {
		hostname, _ = os.Hostname()
		cfg.Agent.Hostname = hostname
	}
	return fmt.Sprintf(`# Written by "probectl-agent join". Every key: docs/configuration.md.
apiVersion: %s
control_plane:
  grpc_addr: %q
tls:
  cert_file: %q
  key_file: %q
  ca_file: %q
identity:
  server: %q
enroll:
  ca_pin: %q
  expected_tenant: %q
  token_file: %q
agent:
  hostname: %q
  capabilities: [%s]
buffer:
  dir: %q
a2a:
  enabled: true
  allow_private_targets: %t
path:
  enabled: true
test_sync:
  allow_private_targets: %t
`, cfg.APIVersion, cfg.ControlPlane.GRPCAddr, cfg.TLS.CertFile, cfg.TLS.KeyFile, cfg.TLS.CAFile, cfg.Identity.Server,
		cfg.Enroll.CAPin, cfg.Enroll.ExpectedTenant, tokenFile, hostname, strings.Join(cfg.Agent.Capabilities, ", "), cfg.Buffer.Dir,
		cfg.A2A.AllowPrivateTargets, cfg.TestSync.AllowPrivateTargets)
}

func keepOldConfig(path string) error {
	old, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.WriteFile(path+".before-join", old, 0o600)
}

func accountIDs(name string) (uid, gid int, err error) {
	account, err := user.Lookup(name)
	if err != nil {
		return 0, 0, fmt.Errorf("the %s account is missing; install the probectl-agent package first", name)
	}
	if uid, err = strconv.Atoi(account.Uid); err == nil {
		gid, err = strconv.Atoi(account.Gid)
	}
	return uid, gid, err
}

// writeOwned replaces a file at once, readable by the service and by nobody else.
func writeOwned(path, content string, mode os.FileMode, uid, gid int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // system configuration directories
		return err
	}
	next, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(next.Name())
	_, err = next.WriteString(content)
	if err := errors.Join(err, next.Chmod(mode), next.Chown(uid, gid), next.Close()); err != nil {
		return fmt.Errorf("this needs root (sudo) to set up %s: %w", path, err)
	}
	return os.Rename(next.Name(), path)
}
