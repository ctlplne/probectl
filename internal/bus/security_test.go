// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bus

import "testing"

// getenvOf returns a getenv that resolves exactly one key (others empty).
func getenvOf(key, val string) func(string) string {
	return func(k string) string {
		if k == key {
			return val
		}
		return ""
	}
}

func TestMaxBufferedFromEnv(t *testing.T) {
	if got := MaxBufferedFromEnv(getenvOf("P_MAX_BUFFERED", ""), "P"); got != 0 {
		t.Errorf("empty = %d, want 0", got)
	}
	if got := MaxBufferedFromEnv(getenvOf("P_MAX_BUFFERED", "123"), "P"); got != 123 {
		t.Errorf("123 = %d, want 123", got)
	}
	if got := MaxBufferedFromEnv(getenvOf("P_MAX_BUFFERED", "12x3"), "P"); got != 0 {
		t.Errorf("non-digit = %d, want 0", got)
	}
	if got := MaxBufferedFromEnv(getenvOf("P_MAX_BUFFERED", "99999999999"), "P"); got != 10_000_000 {
		t.Errorf("overflow = %d, want 10000000", got)
	}
}

func TestSecurityFromEnv(t *testing.T) {
	getenv := func(k string) string {
		switch k {
		case "P_TLS_ENABLED":
			return "true"
		case "P_TLS_CA_FILE":
			return "/ca.pem"
		case "P_TLS_CERT_FILE":
			return "/c.pem"
		case "P_TLS_KEY_FILE":
			return "/k.pem"
		case "P_SASL_MECHANISM":
			return "plain"
		case "P_SASL_USER":
			return "u"
		case "P_SASL_PASSWORD":
			return "p"
		case "P_MAX_BUFFERED":
			return "42"
		default:
			return ""
		}
	}
	s := SecurityFromEnv(getenv, "P")
	if !s.TLSEnabled || s.CAFile != "/ca.pem" || s.CertFile != "/c.pem" || s.KeyFile != "/k.pem" {
		t.Errorf("TLS fields not read: %+v", s)
	}
	if s.SASLMechanism != "plain" || s.SASLUser != "u" || s.SASLPassword != "p" {
		t.Errorf("SASL fields not read: mech=%q user=%q", s.SASLMechanism, s.SASLUser)
	}
	if s.AllowPlaintext {
		t.Error("AllowPlaintext should default to false")
	}
	if s.MaxBufferedRecords != 42 {
		t.Errorf("MaxBufferedRecords = %d, want 42", s.MaxBufferedRecords)
	}
	if err := s.Validate(); err != nil {
		t.Errorf("fully-populated TLS+SASL policy should validate: %v", err)
	}
}

func TestSaslMechanism(t *testing.T) {
	if m, err := (Security{}).saslMechanism(); err != nil || m != nil {
		t.Errorf("empty mechanism: m=%v err=%v, want nil,nil", m, err)
	}
	for _, mech := range []string{"plain", "scram-sha-256", "scram-sha-512", "SCRAM-SHA-512"} {
		m, err := Security{SASLMechanism: mech, SASLUser: "u", SASLPassword: "p"}.saslMechanism()
		if err != nil || m == nil {
			t.Errorf("%s: m=%v err=%v, want non-nil,nil", mech, m, err)
		}
	}
	if _, err := (Security{SASLMechanism: "bogus"}).saslMechanism(); err == nil {
		t.Error("unknown mechanism must error")
	}
}

func TestSecurityTLSConfigHardened(t *testing.T) {
	// TLS on, no CA bundle, no client cert -> hardened client config, no file I/O.
	cfg, err := (Security{TLSEnabled: true}).tlsConfig()
	if err != nil || cfg == nil {
		t.Fatalf("hardened tlsConfig: cfg=%v err=%v", cfg, err)
	}
}

func TestKgoOptsTLSAndSASL(t *testing.T) {
	// MaxBuffered + TLS (hardened, no CA) + SASL plain exercises every kgoOpts
	// branch without a broker or cert files.
	opts, err := Security{TLSEnabled: true, SASLMechanism: "plain", SASLUser: "u", SASLPassword: "p", MaxBufferedRecords: 7}.kgoOpts()
	if err != nil {
		t.Fatalf("kgoOpts: %v", err)
	}
	if len(opts) != 3 {
		t.Errorf("opts = %d, want 3 (maxbuffered + tls + sasl)", len(opts))
	}
}

func TestNetworkBusRequiresBrokerIdentity(t *testing.T) {
	for _, tc := range []struct {
		name string
		sec  Security
	}{
		{name: "TLS alone", sec: Security{TLSEnabled: true}},
		{name: "TLS with CA only", sec: Security{TLSEnabled: true, CAFile: "/ca.pem"}},
		{name: "orphan user", sec: Security{TLSEnabled: true, SASLUser: "u"}},
		{name: "orphan password", sec: Security{TLSEnabled: true, SASLPassword: "p"}},
		{name: "plaintext with unused certificate", sec: Security{AllowPlaintext: true, CertFile: "c", KeyFile: "k"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.sec.Validate(); err == nil {
				t.Fatalf("Validate(%s) accepted a network bus without a usable authenticated transport", tc.name)
			}
		})
	}
	for _, tc := range []struct {
		name string
		sec  Security
	}{
		{name: "mTLS", sec: Security{TLSEnabled: true, CertFile: "c", KeyFile: "k"}},
		{name: "SASL over TLS", sec: Security{TLSEnabled: true, SASLMechanism: "plain", SASLUser: "u", SASLPassword: "p"}},
		{name: "explicit plaintext dev", sec: Security{AllowPlaintext: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.sec.Validate(); err != nil {
				t.Fatalf("Validate(%s) = %v", tc.name, err)
			}
		})
	}
}

func TestNetworkBusDoesNotIgnoreModeCredentials(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    string
		sec     Security
		wantErr bool
	}{
		{name: "Kafka user without mechanism", mode: "kafka", sec: Security{TLSEnabled: true, SASLUser: "u", SASLPassword: "p"}, wantErr: true},
		{name: "NATS SCRAM", mode: "nats", sec: Security{TLSEnabled: true, SASLMechanism: "scram-sha-256", SASLUser: "u", SASLPassword: "p"}, wantErr: true},
		{name: "Kafka SASL", mode: "kafka", sec: Security{TLSEnabled: true, SASLMechanism: "scram-sha-512", SASLUser: "u", SASLPassword: "p"}},
		{name: "Kafka mTLS", mode: "kafka", sec: Security{TLSEnabled: true, CertFile: "c", KeyFile: "k"}},
		{name: "NATS user password", mode: "nats", sec: Security{TLSEnabled: true, SASLUser: "u", SASLPassword: "p"}},
		{name: "NATS mTLS", mode: "nats", sec: Security{TLSEnabled: true, CertFile: "c", KeyFile: "k"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.sec.ValidateForMode(tc.mode)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateForMode(%q) error = %v, wantErr=%t", tc.mode, err, tc.wantErr)
			}
		})
	}
}
