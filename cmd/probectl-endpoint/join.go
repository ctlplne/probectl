// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ctlplne/probectl/internal/agent"
	"github.com/ctlplne/probectl/internal/endpoint"
	"github.com/ctlplne/probectl/internal/version"
)

// joinDevice is the signed-in user's part of the computer that `join` sets up. Tests give
// it another place.
type joinDevice struct {
	goos    string
	config  string // the user's configuration directory, where --managed looks
	data    string // the user's local directory, for the identity and the program
	home    string
	program string // this executable
	uid     int
	run     func(name string, args ...string) error
}

func thisDevice() (joinDevice, error) {
	config, err := os.UserConfigDir()
	if err != nil {
		return joinDevice{}, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return joinDevice{}, err
	}
	data := config
	if runtime.GOOS == "windows" {
		// The configuration directory roams, and may be a share. A private key stays here.
		if data, err = os.UserCacheDir(); err != nil {
			return joinDevice{}, err
		}
	}
	program, err := os.Executable()
	return joinDevice{goos: runtime.GOOS, config: config, data: data, home: home, program: program, uid: os.Getuid(),
		run: func(name string, args ...string) error {
			out, err := exec.Command(name, args...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
			}
			return nil
		}}, err
}

type repeated []string

func (r *repeated) String() string     { return strings.Join(*r, ",") }
func (r *repeated) Set(v string) error { *r = append(*r, v); return nil }

// runEndpointJoin sets a laptop up in one step, for the person who is signed in to it:
//
//	probectl-endpoint join --server https://control:8443 --ca-pin <sha256> --expected-tenant <uuid> --name "Ana's laptop"
//
// with the one-time token on standard input. It needs no administrator. It keeps a copy of
// the program with the user's settings, enrolls the device, and starts it now and whenever
// the user signs in.
func runEndpointJoin(args []string, input io.Reader, output io.Writer, device joinDevice) error {
	flags := flag.NewFlagSet("probectl-endpoint join", flag.ContinueOnError)
	flags.SetOutput(output)
	server := flags.String("server", "", "control-plane address (https://host:8443)")
	grpcAddr := flags.String("grpc-addr", "", "the control plane's agent address, when it is not the same host on port "+agent.DefaultGRPCPort)
	caPin := flags.String("ca-pin", "", "SHA-256 of the control plane's certificate; leave it out when this computer already trusts the certificate")
	tenant := flags.String("expected-tenant", "", "the UUID of the tenant that the token belongs to")
	name := flags.String("name", "", "what the console calls this device (default: its host name)")
	var targets repeated
	flags.Var(&targets, "target", "an https address to check from here; repeat it for more")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("join: the token is read from standard input, never from the command line")
	}
	if *server == "" || *tenant == "" {
		return errors.New("join: --server and --expected-tenant are required; the console shows the whole command under Endpoints, Add a laptop")
	}
	origin, err := url.Parse(*server)
	if err != nil {
		return err
	}
	if *name == "" {
		*name, _ = os.Hostname()
	}
	if *grpcAddr == "" {
		*grpcAddr = net.JoinHostPort(origin.Hostname(), agent.DefaultGRPCPort)
	}
	directory := filepath.Join(device.config, "probectl")
	configFile := filepath.Join(directory, "endpoint.yaml")
	if _, err := os.Stat(configFile); err == nil {
		return fmt.Errorf("join: this user has joined already. To join again, stop probectl-endpoint and remove %s", configFile)
	}
	kept := filepath.Join(device.data, "probectl")
	token, err := agent.ReadEnrollmentToken(input)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	trust, err := agent.ServerTrust(ctx, *server, *caPin)
	if err != nil {
		return err
	}
	for _, each := range []string{directory, kept} {
		if err := os.MkdirAll(each, 0o700); err != nil {
			return err
		}
	}
	caFile := filepath.Join(kept, "control-ca.pem")
	program := filepath.Join(kept, filepath.Base(device.program))
	identity := filepath.Join(kept, "identity")
	config, err := endpointJoinConfig(*tenant, *name, *server, *grpcAddr, identity, targets)
	if err != nil {
		return err
	}
	if err := os.WriteFile(caFile, trust, 0o600); err != nil {
		return err
	}
	if _, _, err := agent.Enroll(ctx, agent.EnrollOptions{Server: *server, Token: token, ExpectedTenant: *tenant, Dir: identity,
		Hostname: *name, Version: version.Get().Version, CAFile: caFile, Store: endpointEnrollmentStore(identity)}); err != nil {
		return err
	}
	if err := copyProgram(device.program, program); err != nil {
		return err
	}
	if err := os.WriteFile(configFile, config, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(output, "Joined as %s. It checks: %s.\n", *name, joinChecks(targets))
	start := startAtSignIn(device, program)
	for path, content := range start.files {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // the user's own service directory
			return err
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil { //nolint:gosec // holds no secret
			return err
		}
	}
	for _, step := range start.steps {
		if err := device.run(step[0], step[1:]...); err != nil {
			return fmt.Errorf("this device has joined, but it could not be set to start by itself: %w. Until then run: %q --managed", err, program)
		}
	}
	fmt.Fprintf(output, "It runs now and each time you sign in. To remove it: %s\n", start.undo)
	return nil
}

func joinChecks(targets []string) string {
	if len(targets) == 0 {
		return "the Wi-Fi and the local network"
	}
	return "the Wi-Fi, the local network and the way to " + strings.Join(targets, ", ")
}

func endpointJoinConfig(tenant, name, server, grpcAddr, identity string, targets []string) ([]byte, error) {
	type control struct {
		Address       string `yaml:"address"`
		EnrollmentURL string `yaml:"enrollment_url"`
		IdentityDir   string `yaml:"identity_dir"`
	}
	settings, err := yaml.Marshal(struct {
		APIVersion string   `yaml:"apiVersion"`
		TenantID   string   `yaml:"tenant_id"`
		AgentID    string   `yaml:"agent_id"`
		Control    control  `yaml:"control"`
		Targets    []string `yaml:"targets,omitempty"`
	}{endpoint.ConfigAPIVersion, tenant, name, control{grpcAddr, server, identity}, targets})
	return append([]byte("# Written by \"probectl-endpoint join\". Every key: docs/configuration.md.\n"), settings...), err
}

// copyProgram keeps the program where it stays when the download is deleted.
func copyProgram(from, to string) error {
	if same, err := sameFile(from, to); err != nil || same {
		return err
	}
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	target, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700) //nolint:gosec // a program has to be executable
	if err != nil {
		return err
	}
	_, err = io.Copy(target, source)
	return errors.Join(err, target.Close())
}

func sameFile(a, b string) (bool, error) {
	first, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	second, err := os.Stat(b)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil && os.SameFile(first, second), err
}

// signInStart is how one system starts a program whenever its user signs in.
type signInStart struct {
	files map[string]string
	steps [][]string
	undo  string
}

func startAtSignIn(device joinDevice, program string) signInStart {
	directory := filepath.Dir(program)
	switch device.goos {
	case "windows":
		const key = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
		// Without PowerShell in between, a console window would stay open on the desktop.
		hidden := `Start-Process -WindowStyle Hidden -FilePath '` + strings.ReplaceAll(program, "'", "''") + `' -ArgumentList '--managed'`
		return signInStart{
			steps: [][]string{
				{"reg", "add", key, "/v", "probectl Endpoint", "/t", "REG_SZ", "/d", `powershell -NoProfile -WindowStyle Hidden -Command "` + hidden + `"`, "/f"},
				{"powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", hidden},
			},
			undo: `Stop-Process -Name probectl-endpoint; reg delete "` + key + `" /v "probectl Endpoint" /f; Remove-Item -Recurse "` + directory + `", "` + filepath.Join(device.config, "probectl") + `"`,
		}
	case "darwin":
		const label = "com.probectl.endpoint.user"
		plist := filepath.Join(device.home, "Library", "LaunchAgents", label+".plist")
		domain := fmt.Sprintf("gui/%d", device.uid)
		return signInStart{
			files: map[string]string{plist: fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>%s</string>
    <key>ProgramArguments</key>
    <array>
        <string>%s</string>
        <string>--managed</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ThrottleInterval</key>
    <integer>30</integer>
</dict>
</plist>
`, label, xmlText(program))},
			steps: [][]string{{"launchctl", "bootstrap", domain, plist}},
			undo:  fmt.Sprintf(`launchctl bootout %s/%s; rm -r "%s" "%s"`, domain, label, plist, directory),
		}
	default:
		const unit = "probectl-endpoint-user.service"
		file := filepath.Join(device.config, "systemd", "user", unit)
		return signInStart{
			files: map[string]string{file: fmt.Sprintf(`# Written by "probectl-endpoint join".
[Unit]
Description=probectl endpoint agent

[Service]
ExecStart="%s" --managed
Restart=on-failure
RestartSec=30

[Install]
WantedBy=default.target
`, strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%").Replace(program))},
			steps: [][]string{{"systemctl", "--user", "daemon-reload"}, {"systemctl", "--user", "enable", "--now", unit}},
			undo:  fmt.Sprintf(`systemctl --user disable --now %s; rm -r "%s" "%s"`, unit, file, directory),
		}
	}
}

func xmlText(text string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
}
