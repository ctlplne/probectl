// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
)

const (
	// DefaultStateDir holds an agent's identity and its result buffer. It is the
	// StateDirectory of the packaged unit.
	DefaultStateDir = "/var/lib/probectl-agent"
	// DefaultGRPCPort is the control plane's agent port in the shipped stacks.
	DefaultGRPCPort = "9443"
)

// systemCABundles is where Linux distributions keep the certificate authorities
// that the whole system trusts.
var systemCABundles = []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"}

// LoadWithoutFile configures an agent that was started with environment
// variables alone, as the console's install command starts one. They say where
// the control plane is and how to recognize it on first contact; everything else
// has the default that a test agent needs.
func LoadWithoutFile() (*Config, error) {
	server := cmp.Or(os.Getenv("PROBECTL_AGENT_ENROLL_SERVER"), os.Getenv("PROBECTL_AGENT_IDENTITY_SERVER"))
	if server == "" {
		return nil, errors.New("no config file (-config or PROBECTL_AGENT_CONFIG), and no PROBECTL_AGENT_ENROLL_SERVER that says where the control plane is")
	}
	private, err := optionalBool("PROBECTL_AGENT_ALLOW_PRIVATE_TARGETS")
	if err != nil {
		return nil, err
	}
	cfg, err := JoinConfig(JoinOptions{Server: server, StateDir: os.Getenv("PROBECTL_AGENT_STATE_DIR"),
		CAPin: os.Getenv("PROBECTL_AGENT_ENROLL_CA_PIN"), AllowPrivateTargets: private})
	if err != nil {
		return nil, err
	}
	if cfg, err = cfg.complete(); err == nil && cfg.Browser.Driver == "browser" { // as the browser agent's image sets it
		cfg.Agent.Capabilities = append(cfg.Agent.Capabilities, "browser")
	}
	return cfg, err
}

func optionalBool(name string) (bool, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return false, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%s must be true or false", name)
	}
	return value, nil
}

// JoinOptions is what an agent must be told to join a control plane.
type JoinOptions struct {
	Server   string // https://host:8443
	GRPCAddr string // host:port; empty = the server's host, on DefaultGRPCPort
	StateDir string // empty = DefaultStateDir
	Hostname string // empty = this host's name
	// CAPin is the SHA-256 of the server's certificate. Without it the server must
	// have a certificate that this system already trusts.
	CAPin string
	// ExpectedTenant refuses a token of any other tenant before spending it.
	ExpectedTenant string
	// AllowPrivateTargets lets the console's tests reach private addresses from
	// here. It is for an operator who runs both ends.
	AllowPrivateTargets bool
}

// JoinConfig is the whole configuration of a test agent that joins by itself.
func JoinConfig(o JoinOptions) (*Config, error) {
	if _, err := enrollmentEndpoint(o.Server, "/enroll/agent", false); err != nil {
		return nil, err
	}
	server, err := url.Parse(o.Server)
	if err != nil {
		return nil, err
	}
	state := cmp.Or(o.StateDir, DefaultStateDir)
	identity := filepath.Join(state, "identity")
	trust := filepath.Join(identity, IdentityServerCAFile)
	if o.CAPin == "" {
		if trust = firstFile(systemCABundles); trust == "" {
			return nil, errors.New("this system has no certificate authorities to check the control plane with; pass its certificate's fingerprint")
		}
	}
	return &Config{
		APIVersion:   ConfigAPIVersion,
		ControlPlane: ControlPlaneConfig{GRPCAddr: cmp.Or(o.GRPCAddr, net.JoinHostPort(server.Hostname(), DefaultGRPCPort))},
		TLS:          TLSConfig{CertFile: filepath.Join(identity, IdentityCertFile), KeyFile: filepath.Join(identity, IdentityKeyFile), CAFile: trust},
		Identity:     IdentityConfig{Server: o.Server},
		Enroll:       EnrollConfig{Server: o.Server, CAPin: o.CAPin, ExpectedTenant: o.ExpectedTenant},
		Agent:        Meta{Hostname: o.Hostname, Capabilities: []string{"icmp", "tcp", "udp", "dns", "http", "voice", "sip", "a2a"}},
		Buffer:       BufferConfig{Dir: filepath.Join(state, "buffer")},
		A2A:          A2AConfig{Enabled: true, AllowPrivateTargets: o.AllowPrivateTargets},
		Path:         PathConfig{Enabled: true},
		TestSync:     TestSyncConfig{AllowPrivateTargets: o.AllowPrivateTargets},
	}, nil
}

func firstFile(paths []string) string {
	for _, path := range paths {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path
		}
	}
	return ""
}
