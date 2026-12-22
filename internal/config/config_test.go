// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package config

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

const testSessionHMACKeyHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
const testDatabaseURL = "postgres://probectl:test-only@localhost:5432/probectl?sslmode=require"

func TestBYOKReferencePrefixFailsStartupWhenAmbiguous(t *testing.T) {
	for _, prefix := range []string{"vault:secret/probectl/byok/{tenant}", "vault:secret/probectl/byok/", "vault:secret/probectl/byok/{tenant}/%2f/"} {
		if _, err := Load(envFunc(map[string]string{"PROBECTL_BYOK_REF_PREFIX": prefix})); err == nil {
			t.Errorf("ambiguous BYOK namespace %q accepted", prefix)
		}
	}
	if _, err := Load(envFunc(map[string]string{"PROBECTL_BYOK_REF_PREFIX": "vault:secret/probectl/byok/{tenant}/"})); err != nil {
		t.Fatalf("documented BYOK namespace rejected: %v", err)
	}
}

func envFunc(m map[string]string) func(string) string {
	return envFuncOpts(m, true)
}

// envFuncNoSessionKey is envFunc WITHOUT the auto-provided session HMAC key, for
// the tests that specifically exercise the AUTHZ-31 key requirement — presence,
// absence and bad values must come from the caller's own map, never this helper.
func envFuncNoSessionKey(m map[string]string) func(string) string {
	return envFuncOpts(m, false)
}

func envFuncOpts(m map[string]string, withSessionKey bool) func(string) string {
	return func(k string) string {
		if value, ok := m[k]; ok {
			return value
		}
		// Database configuration is required in real loads. Most tests in this
		// package exercise an unrelated default, so make their test-only DSN
		// explicit while the dedicated empty-environment test below bypasses
		// this helper and proves production loading fails closed.
		if k == "PROBECTL_DATABASE_URL" {
			return testDatabaseURL
		}
		// AUTHZ-31: PROBECTL_AUTH_MODE defaults to "session", so the production
		// loader now requires a session HMAC key on every default load (an
		// unkeyed session-token digest is an offline second-preimage oracle on a
		// DB read). Provide it here like the DSN above so the many tests that
		// exercise unrelated defaults keep loading; the key-requirement tests use
		// envFuncNoSessionKey and the empty-environment test proves fail-closed.
		if withSessionKey && k == "PROBECTL_SESSION_HMAC_KEY" {
			return testSessionHMACKeyHex
		}
		return ""
	}
}

// External feed mirrors carry operator data (and sometimes an API token), so
// the shipped configuration must reject plaintext and malformed network URLs.
func TestExternalFeedMirrorsRequireVerifiedTransport(t *testing.T) {
	for _, key := range []string{"PROBECTL_THREATINTEL_MIRROR", "PROBECTL_OUTAGE_MIRROR"} {
		for _, base := range []string{"http://mirror.example/feeds", "http://127.0.0.1:8080", "https://user:pass@mirror.example/feeds", "https://mirror.example/feeds?token=x", "relative/mirror"} {
			if _, err := Load(envFunc(map[string]string{key: base})); err == nil {
				t.Errorf("%s accepted unsafe mirror %q", key, base)
			}
		}
		for _, base := range []string{"https://mirror.example/feeds", "file:///srv/mirror", "/srv/mirror"} {
			if _, err := Load(envFunc(map[string]string{key: base})); err != nil {
				t.Errorf("%s rejected safe mirror %q: %v", key, base, err)
			}
		}
	}
}

func durableTenantProfileEnv(profile string) map[string]string {
	return map[string]string{
		"PROBECTL_DEPLOYMENT_PROFILE": profile,
		// CRY-05: production-like profiles must verify the PostgreSQL server
		// certificate, so the baseline writer DSN pins a trust anchor rather
		// than relying on the server-unverified sslmode=require default.
		"PROBECTL_DATABASE_URL":              "postgres://probectl:test-only@pg.example:5432/probectl?sslmode=verify-full&sslrootcert=/run/secrets/pg-ca.pem",
		"PROBECTL_SESSION_HMAC_KEY":          testSessionHMACKeyHex,
		"PROBECTL_BUS_MODE":                  "kafka",
		"PROBECTL_BUS_BROKERS":               "kafka.example:9093",
		"PROBECTL_BUS_TLS_ENABLED":           "true",
		"PROBECTL_BUS_SASL_MECHANISM":        "plain",
		"PROBECTL_BUS_SASL_USER":             "fixture-broker-user",
		"PROBECTL_BUS_SASL_PASSWORD":         "fixture-only-password",
		"PROBECTL_TSDB_MODE":                 "prometheus",
		"PROBECTL_TSDB_URL":                  "https://prometheus.example",
		"PROBECTL_PATHSTORE_MODE":            "clickhouse",
		"PROBECTL_PATHSTORE_URL":             "https://clickhouse.example:8443",
		"PROBECTL_PATHSTORE_READER_USER":     "probectl_path_reader",
		"PROBECTL_FLOWSTORE_MODE":            "clickhouse",
		"PROBECTL_FLOWSTORE_URL":             "https://clickhouse.example:8443",
		"PROBECTL_FLOWSTORE_READER_USER":     "probectl_flow_reader",
		"PROBECTL_OTELSTORE_MODE":            "clickhouse",
		"PROBECTL_OTELSTORE_URL":             "https://clickhouse.example:8443",
		"PROBECTL_OTELSTORE_READER_USER":     "probectl_otel_reader",
		"PROBECTL_EBPFSTORE_MODE":            "clickhouse",
		"PROBECTL_EBPFSTORE_URL":             "https://clickhouse.example:8443",
		"PROBECTL_EBPFSTORE_READER_USER":     "probectl_ebpf_reader",
		"PROBECTL_ENDPOINTSTORE_MODE":        "clickhouse",
		"PROBECTL_ENDPOINTSTORE_URL":         "https://clickhouse.example:8443",
		"PROBECTL_ENDPOINTSTORE_READER_USER": "probectl_endpoint_reader",
		// DPR-285: every scoped lane reads tenants' rows as the reader login.
		"PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE": "/run/secrets/clickhouse-reader-basic-auth.json",
		"PROBECTL_AUDIT_WORM_DIR":                    "/var/lib/probectl/audit-worm",
		"PROBECTL_WORM_SIGNING_KEY_FILE":             "/var/lib/probectl/keys/audit-worm-ed25519.pem",
		"PROBECTL_SIEM_ENABLED":                      "true",
		"PROBECTL_SIEM_ENDPOINT":                     "https://siem.example/ingest",
	}
}

func singleOIDCSessionEnv() map[string]string {
	return map[string]string{
		"PROBECTL_DEPLOYMENT_PROFILE": "single",
		"PROBECTL_AUTH_MODE":          "session",
		"PROBECTL_OIDC_ISSUER":        "https://idp.example.test",
		"PROBECTL_OIDC_CLIENT_ID":     "probectl",
		"PROBECTL_OIDC_CLIENT_SECRET": "client-secret",
		"PROBECTL_OIDC_REDIRECT_URL":  "https://probectl.example.test/auth/callback",
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(envFunc(nil))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.HTTPAddr != ":8080" {
		t.Errorf("HTTPAddr = %q, want :8080", cfg.HTTPAddr)
	}
	if cfg.LogLevel != "info" || cfg.LogFormat != "json" {
		t.Errorf("log defaults = %q/%q, want info/json", cfg.LogLevel, cfg.LogFormat)
	}
	if cfg.MigrateOnBoot {
		t.Error("MigrateOnBoot should default to false")
	}
	if !cfg.HSTSEnabled {
		t.Error("HSTSEnabled should default to true")
	}
	if cfg.DatabaseMaxConns != 25 { // SCALE-009: raised default
		t.Errorf("DatabaseMaxConns = %d, want 25", cfg.DatabaseMaxConns)
	}
	if cfg.DatabaseMinConns != 2 { // SCALE-009: warm floor
		t.Errorf("DatabaseMinConns = %d, want 2", cfg.DatabaseMinConns)
	}
	if cfg.FairnessQueryConcurrency != 4 {
		t.Errorf("FairnessQueryConcurrency = %d, want 4", cfg.FairnessQueryConcurrency)
	}
	if cfg.FairnessQueriesPerMin != 1200 {
		t.Errorf("FairnessQueriesPerMin = %v, want 1200", cfg.FairnessQueriesPerMin)
	}
	if cfg.SessionIdleTimeout != 30*time.Minute {
		t.Errorf("SessionIdleTimeout = %v, want 30m", cfg.SessionIdleTimeout)
	}
	if cfg.SiloFailureMode != SiloFailureQuarantine || !cfg.QuarantineOnSiloFailure() {
		t.Errorf("beta silo failure default = %q, want quarantine", cfg.SiloFailureMode)
	}
}

func TestSiloFailureModeExplicitStopRemainsAvailable(t *testing.T) {
	cfg, err := Load(envFunc(map[string]string{"PROBECTL_SILO_FAILURE_MODE": SiloFailureStop}))
	if err != nil {
		t.Fatalf("load explicit stop mode: %v", err)
	}
	if cfg.SiloFailureMode != SiloFailureStop || cfg.QuarantineOnSiloFailure() {
		t.Errorf("explicit stop mode = %q (quarantine=%t), want stop without quarantine", cfg.SiloFailureMode, cfg.QuarantineOnSiloFailure())
	}
}

func TestLoadRejectsMissingDatabaseURLByDefault(t *testing.T) {
	_, err := Load(func(string) string { return "" })
	if err == nil {
		t.Fatal("empty-environment config load succeeded with no PostgreSQL credential")
	}
	if !strings.Contains(err.Error(), "PROBECTL_DATABASE_URL is required") {
		t.Fatalf("empty-environment error = %q, want required PROBECTL_DATABASE_URL guidance", err)
	}
}

func TestExplicitDevDatabaseURLRemainsSupported(t *testing.T) {
	const explicit = "postgres://probectl:probectl@postgres:5432/probectl?sslmode=disable"
	cfg, err := Load(envFunc(map[string]string{"PROBECTL_DATABASE_URL": explicit}))
	if err != nil {
		t.Fatalf("explicit development DSN should remain supported: %v", err)
	}
	if cfg.DatabaseURL != explicit {
		t.Fatalf("explicit development DSN = %q, want unchanged %q", cfg.DatabaseURL, explicit)
	}
}

func TestKeywordDatabaseDSNRejected(t *testing.T) {
	const (
		writerSecret = "writer_keyword_secret_7654"
		readerSecret = "reader keyword secret 7654"
	)
	tests := []struct {
		name string
		env  map[string]string
	}{
		{
			name: "writer",
			env: map[string]string{
				"PROBECTL_DATABASE_URL": "host=db user=writer password=" + writerSecret + " dbname=probectl sslmode=disable",
			},
		},
		{
			name: "reader",
			env: map[string]string{
				"PROBECTL_DATABASE_URL":      testDatabaseURL,
				"PROBECTL_DATABASE_READ_URL": "host=read-db user=reader password='" + readerSecret + "' dbname=probectl sslmode=disable",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(envFunc(tt.env))
			if err == nil {
				t.Fatal("PostgreSQL keyword/value DSN was accepted; want a postgres:// or postgresql:// URL")
			}
			for _, secret := range []string{writerSecret, readerSecret} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("database validation error disclosed credential %q: %v", secret, err)
				}
			}
		})
	}
}

func TestKeywordDatabaseDSNRedactionFailsClosed(t *testing.T) {
	const (
		writerSecret    = "writer_keyword_secret_8765"
		writerSSLSecret = "writer ssl keyword secret 8765"
		readerSecret    = "reader_keyword_secret_8765"
	)
	cfg := &Config{
		DatabaseURL: "host=db user=writer password=" + writerSecret +
			" sslpassword='" + writerSSLSecret + "' dbname=probectl",
		DatabaseReadURL: "host=read-db user=reader password=" + readerSecret +
			" dbname=probectl",
	}

	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("cfg", "config", cfg)
	snapshot, err := json.Marshal(cfg.Redacted())
	if err != nil {
		t.Fatal(err)
	}
	out := log.String() + string(snapshot)
	for _, secret := range []string{writerSecret, writerSSLSecret, readerSecret} {
		if strings.Contains(out, secret) {
			t.Fatalf("keyword/value database credential leaked through config redaction: %s", out)
		}
	}
}

func TestSessionIdleTimeoutOverride(t *testing.T) {
	cfg, err := Load(envFunc(map[string]string{"PROBECTL_SESSION_IDLE_TIMEOUT": "45m"}))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.SessionIdleTimeout != 45*time.Minute {
		t.Fatalf("SessionIdleTimeout = %v, want 45m", cfg.SessionIdleTimeout)
	}
}

func TestIRInvestigationConfigIsCompleteAndSecretSafe(t *testing.T) {
	unlockKey := base64.StdEncoding.EncodeToString(
		bytes.Repeat([]byte{0x7d}, crypto.KeySize),
	)
	env := map[string]string{
		"PROBECTL_IR_PUBLIC_KEY_DIR":  "/operator/ir/public",
		"PROBECTL_IR_PRIVATE_KEY_DIR": "/operator/ir/private",
		"PROBECTL_IR_UNLOCK_KEY_ID":   "operator-ir-unlock-v1",
		"PROBECTL_IR_UNLOCK_KEY":      unlockKey,
	}
	cfg, err := Load(envFunc(env))
	if err != nil {
		t.Fatalf("load complete IR investigation config: %v", err)
	}
	if cfg.IRPublicKeyDir != env["PROBECTL_IR_PUBLIC_KEY_DIR"] ||
		cfg.IRPrivateKeyDir != env["PROBECTL_IR_PRIVATE_KEY_DIR"] ||
		cfg.IRUnlockKeyID != env["PROBECTL_IR_UNLOCK_KEY_ID"] ||
		cfg.IRUnlockKey != unlockKey {
		t.Fatalf("loaded IR investigation config = %#v", cfg)
	}
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("cfg", "config", cfg)
	redacted, err := json.Marshal(cfg.Redacted())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log.String(), unlockKey) ||
		bytes.Contains(redacted, []byte(unlockKey)) {
		t.Fatal("IR private-artifact unlock key leaked through config diagnostics")
	}

	for name, incomplete := range map[string]map[string]string{
		"unlock without private directory": {
			"PROBECTL_IR_UNLOCK_KEY_ID": "operator-ir-unlock-v1",
			"PROBECTL_IR_UNLOCK_KEY":    unlockKey,
		},
		"private directory without public directory": {
			"PROBECTL_IR_PRIVATE_KEY_DIR": "/operator/ir/private",
			"PROBECTL_IR_UNLOCK_KEY_ID":   "operator-ir-unlock-v1",
			"PROBECTL_IR_UNLOCK_KEY":      unlockKey,
		},
		"private directory without unlock key": {
			"PROBECTL_IR_PUBLIC_KEY_DIR":  "/operator/ir/public",
			"PROBECTL_IR_PRIVATE_KEY_DIR": "/operator/ir/private",
		},
		"invalid unlock key": {
			"PROBECTL_IR_PUBLIC_KEY_DIR":  "/operator/ir/public",
			"PROBECTL_IR_PRIVATE_KEY_DIR": "/operator/ir/private",
			"PROBECTL_IR_UNLOCK_KEY_ID":   "operator-ir-unlock-v1",
			"PROBECTL_IR_UNLOCK_KEY":      "not-a-key",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(envFunc(incomplete)); err == nil {
				t.Fatal("incomplete IR investigation config was accepted")
			}
		})
	}
}

// TENANT-004: DB-enforced ClickHouse tenant isolation must default ON across
// ALL five telemetry planes in the multi-tenant/regulated profile (defense in
// depth above app-layer WHERE scoping, guardrail 7.1) and stay OFF in the
// single-tenant profile.
func TestDeploymentProfileDefaultsCHScoping(t *testing.T) {
	t.Run("single keeps app-layer scoping", func(t *testing.T) {
		cfg, err := Load(envFunc(nil)) // default profile = single
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if cfg.DeploymentProfile != "single" {
			t.Fatalf("DeploymentProfile = %q, want single", cfg.DeploymentProfile)
		}
		for name, on := range map[string]bool{
			"flow": cfg.FlowCHTenantScoping, "otel": cfg.OTelCHTenantScoping,
			"ebpf": cfg.EBPFCHTenantScoping, "path": cfg.PathCHTenantScoping,
			"endpoint": cfg.EndpointCHTenantScoping,
		} {
			if on {
				t.Errorf("single profile: %s CH scoping defaulted ON, want OFF", name)
			}
		}
	})
	for _, profile := range []string{"multi-tenant", "regulated"} {
		t.Run(profile+" enables DB-layer isolation on every plane", func(t *testing.T) {
			cfg, err := Load(envFunc(durableTenantProfileEnv(profile)))
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			for name, on := range map[string]bool{
				"flow": cfg.FlowCHTenantScoping, "otel": cfg.OTelCHTenantScoping,
				"ebpf": cfg.EBPFCHTenantScoping, "path": cfg.PathCHTenantScoping,
				"endpoint": cfg.EndpointCHTenantScoping,
			} {
				if !on {
					t.Errorf("%s profile: %s CH scoping defaulted OFF, want ON (DB-layer isolation)", profile, name)
				}
			}
		})
	}
	t.Run("single profile may explicitly enable one DB scoping plane", func(t *testing.T) {
		env := map[string]string{
			"PROBECTL_OTELSTORE_TENANT_SCOPING": "true",
			"PROBECTL_OTELSTORE_READER_USER":    "probectl_otel_reader",
		}
		cfg, err := Load(envFunc(env))
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if !cfg.OTelCHTenantScoping {
			t.Error("explicit PROBECTL_OTELSTORE_TENANT_SCOPING=true did not apply in single profile")
		}
		if cfg.FlowCHTenantScoping {
			t.Error("flow scoping should still be OFF from the single profile")
		}
	})
}

func TestTenantProfilesRequireClickHouseReaderUsers(t *testing.T) {
	for _, profile := range []string{"multi-tenant", "regulated"} {
		for _, tc := range []struct {
			name string
			env  string
		}{
			{name: "path", env: "PROBECTL_PATHSTORE_READER_USER"},
			{name: "flow", env: "PROBECTL_FLOWSTORE_READER_USER"},
			{name: "otel", env: "PROBECTL_OTELSTORE_READER_USER"},
			{name: "ebpf", env: "PROBECTL_EBPFSTORE_READER_USER"},
			{name: "endpoint", env: "PROBECTL_ENDPOINTSTORE_READER_USER"},
		} {
			t.Run(profile+" missing "+tc.name+" reader", func(t *testing.T) {
				env := durableTenantProfileEnv(profile)
				delete(env, tc.env)
				_, err := Load(envFunc(env))
				if err == nil {
					t.Fatal("tenant profile without a ClickHouse scoped reader user should fail closed")
				}
				msg := err.Error()
				if !strings.Contains(msg, tc.env) || !strings.Contains(msg, "PROBECTL_DEPLOYMENT_PROFILE="+profile) {
					t.Fatalf("error %q missing reader env/profile context", msg)
				}
			})
		}
	}
}

func TestTenantProfilesRejectClickHouseScopingDowngrade(t *testing.T) {
	for _, profile := range []string{"multi-tenant", "regulated"} {
		t.Run(profile, func(t *testing.T) {
			env := durableTenantProfileEnv(profile)
			env["PROBECTL_OTELSTORE_TENANT_SCOPING"] = "false"
			_, err := Load(envFunc(env))
			if err == nil {
				t.Fatal("tenant profile with ClickHouse scoping disabled should fail closed")
			}
			msg := err.Error()
			if !strings.Contains(msg, "PROBECTL_OTELSTORE_TENANT_SCOPING=true") || !strings.Contains(msg, "PROBECTL_OTELSTORE_MODE=clickhouse") {
				t.Fatalf("error %q missing scoping downgrade context", msg)
			}
		})
	}
}

func TestTenantProfilesRejectVolatileStores(t *testing.T) {
	for _, profile := range []string{"multi-tenant", "regulated"} {
		t.Run(profile, func(t *testing.T) {
			_, err := Load(envFunc(map[string]string{
				"PROBECTL_DEPLOYMENT_PROFILE": profile,
				"PROBECTL_SESSION_HMAC_KEY":   testSessionHMACKeyHex,
			}))
			if err == nil {
				t.Fatal("tenant profile with default memory modes should fail closed")
			}
			msg := err.Error()
			for _, want := range []string{
				"PROBECTL_BUS_MODE=memory",
				"PROBECTL_TSDB_MODE=memory",
				"PROBECTL_PATHSTORE_MODE=memory",
				"PROBECTL_FLOWSTORE_MODE=memory",
				"PROBECTL_OTELSTORE_MODE=memory",
				"PROBECTL_EBPFSTORE_MODE=memory",
				"PROBECTL_ENDPOINTSTORE_MODE=memory",
			} {
				if !strings.Contains(msg, want) {
					t.Fatalf("error %q missing volatile mode %s", msg, want)
				}
			}
		})
	}
}

func TestDatastoreTLSRequiredForTenantProfiles(t *testing.T) {
	for _, profile := range []string{"multi-tenant", "regulated"} {
		t.Run(profile+" accepts TLS datastores", func(t *testing.T) {
			env := durableTenantProfileEnv(profile)
			env["PROBECTL_DATABASE_READ_URL"] = "postgres://probectl_reader:secret@pg-ro.example:5432/probectl?sslmode=verify-full&sslrootcert=/run/secrets/pg-ca.pem"
			env["PROBECTL_DATAPLANES"] = "us=https://clickhouse-us.example:8443;eu=https://clickhouse-eu.example:8443"
			// DPR-044: routed planes carry their own credential files; the
			// pooled file stays pinned to the pooled origins.
			env["PROBECTL_DATAPLANE_BASIC_AUTH_FILES"] = "us=/run/secrets/ch-us.json;eu=/run/secrets/ch-eu.json"
			// DPR-323: the scoped profile reads silos as the reader on every
			// plane, so each plane names the reader's credential too.
			env["PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES"] = "us=/run/secrets/ch-us-reader.json;eu=/run/secrets/ch-eu-reader.json"
			if env["PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE"] == "" {
				env["PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE"] = "/run/secrets/ch.json"
			}
			if _, err := Load(envFunc(env)); err != nil {
				t.Fatalf("secure datastore URLs should load: %v", err)
			}
		})

		t.Run(profile+" rejects plaintext postgres writer", func(t *testing.T) {
			env := durableTenantProfileEnv(profile)
			env["PROBECTL_DATABASE_URL"] = "postgres://probectl:secret@pg.example:5432/probectl?sslmode=disable"
			_, err := Load(envFunc(env))
			if err == nil || !strings.Contains(err.Error(), "PROBECTL_DATABASE_URL") || !strings.Contains(err.Error(), "sslrootcert") {
				t.Fatalf("plaintext writer DSN should fail closed with server-verification guidance, got %v", err)
			}
		})

		t.Run(profile+" rejects plaintext postgres read replica", func(t *testing.T) {
			env := durableTenantProfileEnv(profile)
			env["PROBECTL_DATABASE_READ_URL"] = "postgres://probectl_reader:secret@pg-ro.example:5432/probectl"
			_, err := Load(envFunc(env))
			if err == nil || !strings.Contains(err.Error(), "PROBECTL_DATABASE_READ_URL") || !strings.Contains(err.Error(), "sslrootcert") {
				t.Fatalf("plaintext read-replica DSN should fail closed with server-verification guidance, got %v", err)
			}
		})

		for _, tc := range []struct {
			name   string
			urlEnv string
		}{
			{name: "path", urlEnv: "PROBECTL_PATHSTORE_URL"},
			{name: "flow", urlEnv: "PROBECTL_FLOWSTORE_URL"},
			{name: "otel", urlEnv: "PROBECTL_OTELSTORE_URL"},
			{name: "ebpf", urlEnv: "PROBECTL_EBPFSTORE_URL"},
			{name: "endpoint", urlEnv: "PROBECTL_ENDPOINTSTORE_URL"},
		} {
			t.Run(profile+" rejects plaintext "+tc.name+" clickhouse", func(t *testing.T) {
				env := durableTenantProfileEnv(profile)
				env[tc.urlEnv] = "http://clickhouse.example:8123"
				_, err := Load(envFunc(env))
				if err == nil || !strings.Contains(err.Error(), tc.urlEnv) || !strings.Contains(err.Error(), "https://") {
					t.Fatalf("plaintext %s should fail closed with https guidance, got %v", tc.urlEnv, err)
				}
			})
		}

		t.Run(profile+" rejects plaintext residency dataplane", func(t *testing.T) {
			env := durableTenantProfileEnv(profile)
			env["PROBECTL_DATAPLANES"] = "us=http://clickhouse-us.example:8123"
			_, err := Load(envFunc(env))
			if err == nil || !strings.Contains(err.Error(), "PROBECTL_DATAPLANES") || !strings.Contains(err.Error(), "https://") {
				t.Fatalf("plaintext dataplane should fail closed with https guidance, got %v", err)
			}
		})
	}
}

func TestDatastoreTLSRejectsPostgresHostOverrides(t *testing.T) {
	for _, profile := range []string{"multi-tenant", "regulated"} {
		for _, name := range []string{"PROBECTL_DATABASE_URL", "PROBECTL_DATABASE_READ_URL"} {
			t.Run(profile+"/"+name, func(t *testing.T) {
				env := durableTenantProfileEnv(profile)
				env[name] = "postgres://probectl:secret@pg.example:5432/probectl?sslmode=verify-full&host=other.example"
				_, err := Load(envFunc(env))
				if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "authority host") {
					t.Fatalf("PostgreSQL query host override should fail closed, got %v", err)
				}
			})
		}
	}
}

func TestDatastoreTLSAllowsSingleProfileDevLoopback(t *testing.T) {
	cfg, err := Load(envFunc(map[string]string{
		"PROBECTL_DEPLOYMENT_PROFILE": "single",
		"PROBECTL_DATABASE_URL":       "postgres://probectl:probectl@localhost:5432/probectl?sslmode=disable",
		"PROBECTL_PATHSTORE_MODE":     "clickhouse",
		"PROBECTL_PATHSTORE_URL":      "http://localhost:8123",
	}))
	if err != nil {
		t.Fatalf("single-profile dev loopback datastore URLs should remain loadable: %v", err)
	}
	if cfg.DatabaseURL == "" || cfg.PathStoreURL == "" {
		t.Fatalf("expected dev datastore URLs to load, got database=%q path=%q", cfg.DatabaseURL, cfg.PathStoreURL)
	}
}

func TestSessionHMACKeyRequiredForTenantProfiles(t *testing.T) {
	t.Run("single oidc session requires session hmac key", func(t *testing.T) {
		_, err := Load(envFuncNoSessionKey(singleOIDCSessionEnv()))
		if err == nil || !strings.Contains(err.Error(), "PROBECTL_SESSION_HMAC_KEY is required") {
			t.Fatalf("single-profile OIDC session auth without session HMAC key should fail closed; got %v", err)
		}
	})

	t.Run("single oidc session accepts valid session hmac key", func(t *testing.T) {
		env := singleOIDCSessionEnv()
		env["PROBECTL_SESSION_HMAC_KEY"] = testSessionHMACKeyHex
		cfg, err := Load(envFuncNoSessionKey(env))
		if err != nil {
			t.Fatalf("single-profile OIDC session auth with HMAC key should load: %v", err)
		}
		if len(cfg.SessionHMACKey) != crypto.KeySize {
			t.Fatalf("SessionHMACKey length = %d, want %d", len(cfg.SessionHMACKey), crypto.KeySize)
		}
	})

	for _, profile := range []string{"multi-tenant", "regulated"} {
		t.Run(profile+" requires session hmac key", func(t *testing.T) {
			_, err := Load(envFuncNoSessionKey(map[string]string{
				"PROBECTL_DEPLOYMENT_PROFILE": profile,
				"PROBECTL_AUTH_MODE":          "session",
			}))
			if err == nil || !strings.Contains(err.Error(), "PROBECTL_SESSION_HMAC_KEY is required") {
				t.Fatalf("missing session HMAC key should fail closed; got %v", err)
			}
		})

		t.Run(profile+" accepts valid session hmac key", func(t *testing.T) {
			env := durableTenantProfileEnv(profile)
			env["PROBECTL_AUTH_MODE"] = "session"
			cfg, err := Load(envFuncNoSessionKey(env))
			if err != nil {
				t.Fatalf("load with session HMAC key: %v", err)
			}
			if len(cfg.SessionHMACKey) != crypto.KeySize {
				t.Fatalf("SessionHMACKey length = %d, want %d", len(cfg.SessionHMACKey), crypto.KeySize)
			}
		})
	}
}

// TestSessionHMACKeyRequiredForSingleProfileSessionAuth pins AUTHZ-31: a
// single-profile, session-mode install with NO OIDC configured still mints and
// stores session-token digests, so PROBECTL_SESSION_HMAC_KEY is required even
// there. Before the fix this exact combination (also the shipped default, since
// PROBECTL_AUTH_MODE and PROBECTL_DEPLOYMENT_PROFILE both default to
// session/single) loaded successfully and internal/auth then silently hashed
// session tokens with UNKEYED SHA-256 — a DB read of the session table became an
// offline second-preimage oracle. The table drives the real exported loader
// (config.Load) with a session-key-free env so the key must come from the case.
func TestSessionHMACKeyRequiredForSingleProfileSessionAuth(t *testing.T) {
	for _, tc := range []struct {
		name    string
		key     string
		wantErr bool
	}{
		{name: "no key fails closed", key: "", wantErr: true},
		{name: "valid key loads", key: testSessionHMACKeyHex, wantErr: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{
				"PROBECTL_DEPLOYMENT_PROFILE": "single",
				"PROBECTL_AUTH_MODE":          "session",
				// No OIDC vars on purpose: the vulnerable path had no IdP.
			}
			if tc.key != "" {
				env["PROBECTL_SESSION_HMAC_KEY"] = tc.key
			}
			cfg, err := Load(envFuncNoSessionKey(env))
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "PROBECTL_SESSION_HMAC_KEY is required") {
					t.Fatalf("single-profile session auth with no OIDC and no HMAC key must fail closed (AUTHZ-31); got err=%v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("single-profile session auth with a valid HMAC key should load; got %v", err)
			}
			if len(cfg.SessionHMACKey) != crypto.KeySize {
				t.Fatalf("SessionHMACKey length = %d, want %d", len(cfg.SessionHMACKey), crypto.KeySize)
			}
		})
	}
}

func TestSessionHMACKeyHexValidation(t *testing.T) {
	for name, value := range map[string]string{
		"bad hex":   "not-hex",
		"too short": "000102",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(envFunc(map[string]string{"PROBECTL_SESSION_HMAC_KEY": value}))
			if err == nil || !strings.Contains(err.Error(), "PROBECTL_SESSION_HMAC_KEY") {
				t.Fatalf("invalid session HMAC key should be rejected, got %v", err)
			}
		})
	}
}

func TestResultPipelineConfig(t *testing.T) {
	// Defaults: in-process bus + TSDB, no external dependencies.
	cfg, err := Load(envFunc(nil))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.BusMode != "memory" || cfg.TSDBMode != "memory" {
		t.Errorf("pipeline defaults = %q/%q, want memory/memory", cfg.BusMode, cfg.TSDBMode)
	}
	if cfg.IngestWriteWorkers != 4 || cfg.IngestWriteQueue != 0 {
		t.Errorf("ingest write defaults = workers %d queue %d, want workers 4 queue 0", cfg.IngestWriteWorkers, cfg.IngestWriteQueue)
	}

	// Kafka + Prometheus with their required settings (brokers are trimmed).
	// Kafka requires TLS (U-010) — the happy path enables it.
	cfg, err = Load(envFunc(map[string]string{
		"PROBECTL_BUS_MODE":             "kafka",
		"PROBECTL_BUS_BROKERS":          "b1:9092, b2:9092",
		"PROBECTL_BUS_TLS_ENABLED":      "true",
		"PROBECTL_BUS_SASL_MECHANISM":   "plain",
		"PROBECTL_BUS_SASL_USER":        "fixture-broker-user",
		"PROBECTL_BUS_SASL_PASSWORD":    "fixture-only-password",
		"PROBECTL_TSDB_MODE":            "prometheus",
		"PROBECTL_TSDB_URL":             "http://prom:9090",
		"PROBECTL_INGEST_WRITE_WORKERS": "12",
		"PROBECTL_INGEST_WRITE_QUEUE":   "2048",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.BusBrokers) != 2 || cfg.BusBrokers[0] != "b1:9092" || cfg.BusBrokers[1] != "b2:9092" {
		t.Errorf("BusBrokers = %v, want [b1:9092 b2:9092]", cfg.BusBrokers)
	}
	if cfg.IngestWriteWorkers != 12 || cfg.IngestWriteQueue != 2048 {
		t.Errorf("ingest write config = workers %d queue %d, want workers 12 queue 2048", cfg.IngestWriteWorkers, cfg.IngestWriteQueue)
	}

	// kafka without brokers and prometheus without a URL must both fail.
	if _, err := Load(envFunc(map[string]string{"PROBECTL_BUS_MODE": "kafka"})); err == nil || !strings.Contains(err.Error(), "PROBECTL_BUS_BROKERS") {
		t.Errorf("kafka without brokers should fail with a brokers error, got %v", err)
	}
	if _, err := Load(envFunc(map[string]string{"PROBECTL_TSDB_MODE": "prometheus"})); err == nil || !strings.Contains(err.Error(), "PROBECTL_TSDB_URL") {
		t.Errorf("prometheus without a URL should fail with a URL error, got %v", err)
	}

	// U-010 fail-closed: kafka without TLS is refused unless the explicit
	// dev-only plaintext flag is set.
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_BUS_MODE":    "kafka",
		"PROBECTL_BUS_BROKERS": "b1:9092",
	})); err == nil || !strings.Contains(err.Error(), "without TLS is refused") {
		t.Errorf("plaintext kafka should be refused, got %v", err)
	}
	// DPR-119: the durable lightweight transport is held to the same rule —
	// a "smaller" bus is not a plaintext bus.
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_BUS_MODE":    "nats",
		"PROBECTL_BUS_BROKERS": "nats://b1:4222",
	})); err == nil || !strings.Contains(err.Error(), "without TLS is refused") {
		t.Errorf("plaintext nats should be refused, got %v", err)
	}
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_BUS_MODE": "nats",
	})); err == nil || !strings.Contains(err.Error(), "PROBECTL_BUS_BROKERS") {
		t.Errorf("nats without servers should be refused, got %v", err)
	}
	if cfg, err := Load(envFunc(map[string]string{
		"PROBECTL_BUS_MODE":          "nats",
		"PROBECTL_BUS_BROKERS":       "tls://b1:4222,tls://b2:4222",
		"PROBECTL_BUS_TLS_ENABLED":   "true",
		"PROBECTL_BUS_SASL_USER":     "fixture-broker-user",
		"PROBECTL_BUS_SASL_PASSWORD": "fixture-only-password",
	})); err != nil || cfg.BusMode != "nats" || len(cfg.BusBrokers) != 2 {
		t.Errorf("nats with TLS should load, got cfg=%v err=%v", cfg, err)
	}
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_BUS_MODE":            "kafka",
		"PROBECTL_BUS_BROKERS":         "b1:9092",
		"PROBECTL_BUS_ALLOW_PLAINTEXT": "true",
	})); err != nil {
		t.Errorf("explicit dev plaintext flag should load, got %v", err)
	}
}

func TestProductionBusRefusesPlaintextEscape(t *testing.T) {
	for _, profile := range []string{"multi-tenant", "regulated"} {
		env := durableTenantProfileEnv(profile)
		env["PROBECTL_BUS_ALLOW_PLAINTEXT"] = "true"
		if _, err := Load(envFunc(env)); err == nil || !strings.Contains(err.Error(), "PROBECTL_BUS_ALLOW_PLAINTEXT") {
			t.Fatalf("profile %s accepted the dev broker escape: %v", profile, err)
		}
	}
}

func TestDatastoreBasicAuthFileConfig(t *testing.T) {
	cfg, err := Load(envFunc(map[string]string{
		"PROBECTL_TSDB_MODE":                  "prometheus",
		"PROBECTL_TSDB_URL":                   "https://prometheus.example",
		"PROBECTL_TSDB_BASIC_AUTH_FILE":       "/run/secrets/prometheus-basic-auth.json",
		"PROBECTL_OTELSTORE_MODE":             "clickhouse",
		"PROBECTL_OTELSTORE_URL":              "https://clickhouse.example:8443",
		"PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE": "/run/secrets/clickhouse-basic-auth.json",
		"PROBECTL_OTELSTORE_TENANT_SCOPING":   "true",
		"PROBECTL_OTELSTORE_READER_USER":      "probectl_otel_reader",
		"PROBECTL_INGEST_STRICT_TENANT_LANES": "true",
		// DPR-285: the scoped lane's reader credential.
		"PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE": "/run/secrets/clickhouse-reader-basic-auth.json",
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.TSDBBasicAuthFile != "/run/secrets/prometheus-basic-auth.json" {
		t.Fatalf("TSDBBasicAuthFile = %q", cfg.TSDBBasicAuthFile)
	}
	if cfg.ClickHouseBasicAuthFile != "/run/secrets/clickhouse-basic-auth.json" {
		t.Fatalf("ClickHouseBasicAuthFile = %q", cfg.ClickHouseBasicAuthFile)
	}

	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{
			name: "tsdb auth without prometheus",
			env:  map[string]string{"PROBECTL_TSDB_BASIC_AUTH_FILE": "/run/secrets/prom.json"},
			want: "requires PROBECTL_TSDB_MODE=prometheus",
		},
		{
			name: "clickhouse auth without clickhouse store",
			env:  map[string]string{"PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE": "/run/secrets/ch.json"},
			want: "requires at least one ClickHouse-backed store mode",
		},
		{
			name: "routed data plane without its own credential file (DPR-044)",
			env: map[string]string{
				"PROBECTL_OTELSTORE_MODE":             "clickhouse",
				"PROBECTL_OTELSTORE_URL":              "https://clickhouse.example:8443",
				"PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE": "/run/secrets/ch.json",
				"PROBECTL_DATAPLANES":                 "east=https://clickhouse-east.example:8443",
			},
			want: `plane "east" has no credential file`,
		},
		{
			name: "data plane credential for an unknown plane",
			env: map[string]string{
				"PROBECTL_OTELSTORE_MODE":             "clickhouse",
				"PROBECTL_OTELSTORE_URL":              "https://clickhouse.example:8443",
				"PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE": "/run/secrets/ch.json",
				"PROBECTL_DATAPLANES":                 "east=https://clickhouse-east.example:8443",
				"PROBECTL_DATAPLANE_BASIC_AUTH_FILES": "east=/run/secrets/ch-east.json;west=/run/secrets/ch-west.json",
			},
			want: `names data plane "west" which is not in PROBECTL_DATAPLANES`,
		},
		{
			name: "data plane on the pooled origin must reuse the pooled file",
			env: map[string]string{
				"PROBECTL_OTELSTORE_MODE":             "clickhouse",
				"PROBECTL_OTELSTORE_URL":              "https://clickhouse.example:8443",
				"PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE": "/run/secrets/ch.json",
				"PROBECTL_DATAPLANES":                 "lab=https://clickhouse.example:8443",
				"PROBECTL_DATAPLANE_BASIC_AUTH_FILES": "lab=/run/secrets/other.json",
			},
			want: "shares the pooled ClickHouse origin",
		},
		{
			name: "data plane credential files need the pooled file",
			env: map[string]string{
				"PROBECTL_OTELSTORE_MODE":             "clickhouse",
				"PROBECTL_OTELSTORE_URL":              "https://clickhouse.example:8443",
				"PROBECTL_DATAPLANES":                 "east=https://clickhouse-east.example:8443",
				"PROBECTL_DATAPLANE_BASIC_AUTH_FILES": "east=/run/secrets/ch-east.json",
			},
			want: "requires PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(envFunc(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestDataPlaneTSDBConfig (FX-48, F34): each residency plane's own TSDB needs
// the prometheus mode, an http(s) URL with no credentials that is not the
// default TSDB, and, when the default TSDB is authenticated, its own absolute
// credential file, so the default credential never reaches a plane's origin.
func TestDataPlaneTSDBConfig(t *testing.T) {
	base := func(extra map[string]string) map[string]string {
		env := map[string]string{
			"PROBECTL_TSDB_MODE":           "prometheus",
			"PROBECTL_TSDB_URL":            "https://tsdb.example:8428",
			"PROBECTL_DATAPLANES":          "eu=http://127.0.0.1:8123",
			"PROBECTL_DATAPLANE_TSDB_URLS": "eu=https://tsdb-eu.example:8428",
		}
		for k, v := range extra {
			env[k] = v
		}
		return env
	}
	cfg, err := Load(envFunc(base(map[string]string{
		"PROBECTL_TSDB_BASIC_AUTH_FILE":            "/run/secrets/tsdb.json",
		"PROBECTL_DATAPLANE_TSDB_BASIC_AUTH_FILES": "eu=/run/secrets/tsdb-eu.json",
	})))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DataPlaneTSDBURLs != "eu=https://tsdb-eu.example:8428" || cfg.DataPlaneTSDBBasicAuthFiles["eu"] != "/run/secrets/tsdb-eu.json" {
		t.Fatalf("plane TSDB config = %q %v", cfg.DataPlaneTSDBURLs, cfg.DataPlaneTSDBBasicAuthFiles)
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"needs data planes", map[string]string{"PROBECTL_DATAPLANES": ""}, "need PROBECTL_DATAPLANES"},
		{"needs prometheus mode", map[string]string{"PROBECTL_TSDB_MODE": "memory", "PROBECTL_TSDB_URL": ""}, "needs PROBECTL_TSDB_MODE=prometheus"},
		{"no credentials in the URL", map[string]string{"PROBECTL_DATAPLANE_TSDB_URLS": "eu=https://user:pw@tsdb-eu.example:8428"}, "with no credentials in it"},
		{"not the default TSDB", map[string]string{"PROBECTL_DATAPLANE_TSDB_URLS": "eu=https://TSDB.example:8428/other"}, "is the default TSDB"},
		{"own credential when the default has one", map[string]string{"PROBECTL_TSDB_BASIC_AUTH_FILE": "/run/secrets/tsdb.json"}, "has no credential file"},
		{"credential for an unknown plane", map[string]string{"PROBECTL_DATAPLANE_TSDB_BASIC_AUTH_FILES": "us=/run/secrets/tsdb-us.json"}, "names plane \"us\" which is not in PROBECTL_DATAPLANE_TSDB_URLS"},
		{"absolute credential path", map[string]string{"PROBECTL_DATAPLANE_TSDB_BASIC_AUTH_FILES": "eu=secrets/tsdb-eu.json"}, "must be an absolute path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(envFunc(base(tc.env)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestDataPlaneReaderCredentialConfig (DPR-323): with tenant scoping on, a
// siloed or hybrid tenant's reads on a residency plane run as the reader
// login, so every plane off the pooled origin names the reader's credential
// for that plane — fail closed at config load, never a fall back to the
// control login.
func TestDataPlaneReaderCredentialConfig(t *testing.T) {
	scoped := func(extra map[string]string) map[string]string {
		env := map[string]string{
			"PROBECTL_OTELSTORE_MODE":                    "clickhouse",
			"PROBECTL_OTELSTORE_URL":                     "https://clickhouse.example:8443",
			"PROBECTL_OTELSTORE_TENANT_SCOPING":          "true",
			"PROBECTL_OTELSTORE_READER_USER":             "probectl_reader",
			"PROBECTL_INGEST_STRICT_TENANT_LANES":        "true",
			"PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE":        "/run/secrets/ch.json",
			"PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE": "/run/secrets/ch-reader.json",
			"PROBECTL_DATAPLANES":                        "east=https://clickhouse-east.example:8443",
			"PROBECTL_DATAPLANE_BASIC_AUTH_FILES":        "east=/run/secrets/ch-east.json",
		}
		for k, v := range extra {
			if v == "" {
				delete(env, k)
				continue
			}
			env[k] = v
		}
		return env
	}
	cfg, err := Load(envFunc(scoped(map[string]string{
		"PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES": "east=/run/secrets/ch-east-reader.json",
	})))
	if err != nil {
		t.Fatalf("a scoped deployment with a reader credential per plane must load: %v", err)
	}
	if got := cfg.DataPlaneReaderBasicAuthFiles["east"]; got != "/run/secrets/ch-east-reader.json" {
		t.Fatalf("DataPlaneReaderBasicAuthFiles[east] = %q", got)
	}
	// DPR-327: a residency plane without a reader credential loads. Only a
	// plane that hosts a siloed or hybrid tenant needs one, and that is known
	// at boot, where DataPlaneReaderGap names the missing entry.
	cfg, err = Load(envFunc(scoped(nil)))
	if err != nil {
		t.Fatalf("an install with a residency plane but no tenant on it must need nothing new: %v", err)
	}
	if err := cfg.DataPlaneReaderGap("east"); err == nil || !strings.Contains(err.Error(), "east=/path/to/reader-credential.json to PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES") {
		t.Fatalf("DataPlaneReaderGap(east) = %v, want the missing entry named", err)
	}
	if err := cfg.DataPlaneReaderGap("west"); err == nil {
		t.Fatal("an unconfigured plane must not be reported reachable")
	}
	cfg, err = Load(envFunc(scoped(map[string]string{"PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES": "east=/run/secrets/ch-east-reader.json"})))
	if err != nil || cfg.DataPlaneReaderGap("east") != nil {
		t.Fatalf("a pinned plane reader must be reachable: load %v, gap %v", err, cfg.DataPlaneReaderGap("east"))
	}
	unscoped := scoped(map[string]string{"PROBECTL_OTELSTORE_TENANT_SCOPING": "false", "PROBECTL_OTELSTORE_READER_USER": "", "PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE": ""})
	if cfg, err := Load(envFunc(unscoped)); err != nil || cfg.DataPlaneReaderGap("east") != nil {
		t.Fatalf("without tenant scoping no read runs as the reader: load %v", err)
	}
	// Per store: a plane on the flow store's origin is not on the otel
	// store's, so the otel reader cannot reach it without an entry.
	split := scoped(map[string]string{
		"PROBECTL_DATAPLANES":                 "lab=https://clickhouse.example:8443",
		"PROBECTL_DATAPLANE_BASIC_AUTH_FILES": "lab=/run/secrets/ch.json",
		"PROBECTL_FLOWSTORE_MODE":             "clickhouse",
		"PROBECTL_FLOWSTORE_URL":              "https://clickhouse.example:8443",
		"PROBECTL_FLOWSTORE_TENANT_SCOPING":   "true",
		"PROBECTL_FLOWSTORE_READER_USER":      "probectl_reader",
		"PROBECTL_OTELSTORE_URL":              "https://clickhouse-otel.example:8443",
	})
	if cfg, err := Load(envFunc(split)); err != nil {
		t.Fatalf("split stores: %v", err)
	} else if err := cfg.DataPlaneReaderGap("lab"); err == nil || !strings.Contains(err.Error(), "PROBECTL_OTELSTORE_URL") {
		t.Fatalf("DataPlaneReaderGap(lab) = %v, want the otel store's reader named", err)
	}
	// A plane on the pooled origin uses the reader's own credential.
	if cfg, err := Load(envFunc(scoped(map[string]string{
		"PROBECTL_DATAPLANES":                 "lab=https://clickhouse.example:8443",
		"PROBECTL_DATAPLANE_BASIC_AUTH_FILES": "lab=/run/secrets/ch.json",
	}))); err != nil || cfg.DataPlaneReaderGap("lab") != nil {
		t.Fatalf("a plane on the pooled origin needs no separate reader file: %v", err)
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{name: "a reader credential for an unknown plane", env: scoped(map[string]string{
			"PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES": "east=/run/secrets/r-east.json;west=/run/secrets/r-west.json"}),
			want: `PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES names data plane "west"`},
		{name: "a relative reader credential path", env: scoped(map[string]string{
			"PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES": "east=secrets/r-east.json"}),
			want: "must be an absolute path"},
		{name: "the plane's control credential as its reader", env: scoped(map[string]string{
			"PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES": "east=/run/secrets/ch-east.json"}),
			want: "names a control credential file"},
		{name: "the pooled control credential as a plane reader", env: scoped(map[string]string{
			"PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES": "east=/run/secrets/ch.json"}),
			want: "names a control credential file"},
		{name: "a pooled-origin plane naming another reader file", env: scoped(map[string]string{
			"PROBECTL_DATAPLANES":                        "lab=https://clickhouse.example:8443",
			"PROBECTL_DATAPLANE_BASIC_AUTH_FILES":        "lab=/run/secrets/ch.json",
			"PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES": "lab=/run/secrets/other-reader.json"}),
			want: "its reader credential file must be PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE"},
		{name: "plane reader credentials without the reader credential", env: map[string]string{
			"PROBECTL_OTELSTORE_MODE":                    "clickhouse",
			"PROBECTL_OTELSTORE_URL":                     "https://clickhouse.example:8443",
			"PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE":        "/run/secrets/ch.json",
			"PROBECTL_DATAPLANES":                        "east=https://clickhouse-east.example:8443",
			"PROBECTL_DATAPLANE_BASIC_AUTH_FILES":        "east=/run/secrets/ch-east.json",
			"PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES": "east=/run/secrets/r-east.json"},
			want: "PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES requires PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(envFunc(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestProductionProfilesRequirePrometheusTLSWithoutURLCredentials(t *testing.T) {
	for _, profile := range []string{"multi-tenant", "regulated"} {
		t.Run(profile+" plaintext", func(t *testing.T) {
			env := durableTenantProfileEnv(profile)
			env["PROBECTL_TSDB_URL"] = "http://prometheus.example:9090"
			env["PROBECTL_TSDB_BASIC_AUTH_FILE"] = "/run/secrets/prom.json"
			_, err := Load(envFunc(env))
			if err == nil || !strings.Contains(err.Error(), "https:// Prometheus/VictoriaMetrics") {
				t.Fatalf("error = %v, want Prometheus TLS refusal", err)
			}
		})
		t.Run(profile+" URL userinfo", func(t *testing.T) {
			env := durableTenantProfileEnv(profile)
			env["PROBECTL_TSDB_URL"] = "https://user:password@prometheus.example:9090"
			_, err := Load(envFunc(env))
			if err == nil || !strings.Contains(err.Error(), "no URL credentials") {
				t.Fatalf("error = %v, want URL credential refusal", err)
			}
		})
	}
}

func TestFlowEnrichmentCacheMaxConfig(t *testing.T) {
	cfg, err := Load(envFunc(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FlowEnrichCacheMax != 65536 {
		t.Fatalf("FlowEnrichCacheMax default = %d, want 65536", cfg.FlowEnrichCacheMax)
	}
	cfg, err = Load(envFunc(map[string]string{"PROBECTL_FLOW_ENRICH_CACHE_MAX": "128"}))
	if err != nil {
		t.Fatalf("load override: %v", err)
	}
	if cfg.FlowEnrichCacheMax != 128 {
		t.Fatalf("FlowEnrichCacheMax override = %d, want 128", cfg.FlowEnrichCacheMax)
	}
	if _, err := Load(envFunc(map[string]string{"PROBECTL_FLOW_ENRICH_CACHE_MAX": "0"})); err == nil || !strings.Contains(err.Error(), "PROBECTL_FLOW_ENRICH_CACHE_MAX") {
		t.Fatalf("zero cache max should fail closed, got %v", err)
	}
}

func TestLoadOverrides(t *testing.T) {
	cfg, err := Load(envFunc(map[string]string{
		"PROBECTL_HTTP_ADDR":          ":9000",
		"PROBECTL_LOG_LEVEL":          "debug",
		"PROBECTL_LOG_FORMAT":         "text",
		"PROBECTL_MIGRATE_ON_BOOT":    "true",
		"PROBECTL_SHUTDOWN_TIMEOUT":   "30s",
		"PROBECTL_DATABASE_MAX_CONNS": "20",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.HTTPAddr != ":9000" || cfg.LogLevel != "debug" || cfg.LogFormat != "text" {
		t.Errorf("overrides not applied: %+v", cfg)
	}
	if !cfg.MigrateOnBoot {
		t.Error("MigrateOnBoot should be true")
	}
	if cfg.ShutdownTimeout.String() != "30s" {
		t.Errorf("ShutdownTimeout = %s, want 30s", cfg.ShutdownTimeout)
	}
	if cfg.DatabaseMaxConns != 20 {
		t.Errorf("DatabaseMaxConns = %d, want 20", cfg.DatabaseMaxConns)
	}
}

func TestDeploymentThemeOverrides(t *testing.T) {
	raw := `{"--primary":"28 85% 30%","--primary-foreground":"0 0% 100%"}`
	cfg, err := Load(envFunc(map[string]string{"PROBECTL_THEME_OVERRIDES": raw}))
	if err != nil {
		t.Fatalf("valid deployment theme: %v", err)
	}
	if got := cfg.ThemeOverrides["--primary"]; got != "28 85% 30%" {
		t.Fatalf("accent = %q", got)
	}
	for name, value := range map[string]string{
		"invalid JSON":    `{`,
		"unsafe token":    `{"--space-4":"99px"}`,
		"retired token":   `{"--color-accent":"28 85% 30%"}`,
		"hex for triplet": `{"--primary":"#6a4cf0"}`,
		"bad contrast":    `{"--foreground":"0 0% 100%"}`,
		"non-string JSON": `{"--primary":42}`,
	} {
		if _, err := Load(envFunc(map[string]string{"PROBECTL_THEME_OVERRIDES": value})); err == nil ||
			!strings.Contains(err.Error(), "PROBECTL_THEME_OVERRIDES") {
			t.Errorf("%s should fail closed, got %v", name, err)
		}
	}
}

func TestLoadReportsMultipleErrors(t *testing.T) {
	_, err := Load(envFunc(map[string]string{
		"PROBECTL_LOG_LEVEL":          "verbose", // invalid enum
		"PROBECTL_LOG_FORMAT":         "xml",     // invalid enum
		"PROBECTL_HTTP_READ_TIMEOUT":  "soon",    // invalid duration
		"PROBECTL_DATABASE_MAX_CONNS": "1",       // out of range (one lease session + one worker minimum)
	}))
	if err == nil {
		t.Fatal("expected validation errors")
	}
	for _, want := range []string{"PROBECTL_LOG_LEVEL", "PROBECTL_LOG_FORMAT", "PROBECTL_HTTP_READ_TIMEOUT", "PROBECTL_DATABASE_MAX_CONNS"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %s; got: %v", want, err)
		}
	}
}

func TestSingletonLeaseConfig(t *testing.T) {
	cfg, err := Load(envFunc(map[string]string{"PROBECTL_SINGLETON_LEASE_INTERVAL": "750ms"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SingletonLeaseInterval != 750*time.Millisecond {
		t.Fatalf("SingletonLeaseInterval = %s, want 750ms", cfg.SingletonLeaseInterval)
	}
	_, err = Load(envFunc(map[string]string{"PROBECTL_SINGLETON_LEASE_INTERVAL": "100ms"}))
	if err == nil || !strings.Contains(err.Error(), "PROBECTL_SINGLETON_LEASE_INTERVAL") {
		t.Fatalf("unsafe lease interval must fail validation, got %v", err)
	}
}

func TestLoadMinExceedsMax(t *testing.T) {
	_, err := Load(envFunc(map[string]string{
		"PROBECTL_DATABASE_MIN_CONNS": "5",
		"PROBECTL_DATABASE_MAX_CONNS": "2",
	}))
	if err == nil {
		t.Fatal("expected min>max validation error")
	}
}

// WIRE-002: a remote OTLP export target must be encrypted; a plaintext
// http:// collector (or an Insecure gRPC remote) is refused by default, while
// loopback stays usable for a co-located dev collector.
func TestOTLPExportRequiresEncryptedRemote(t *testing.T) {
	// HTTP protocol + remote http:// endpoint => refused.
	_, err := Load(envFunc(map[string]string{
		"PROBECTL_OTLP_EXPORT_PROTOCOL": "http",
		"PROBECTL_OTLP_EXPORT_ENDPOINT": "http://collector.example.com:4318",
	}))
	if err == nil || !strings.Contains(err.Error(), "PROBECTL_OTLP_EXPORT_ENDPOINT must be https") {
		t.Fatalf("remote http OTLP export must be refused; got: %v", err)
	}

	// HTTP protocol + remote https:// endpoint => allowed.
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_OTLP_EXPORT_PROTOCOL": "http",
		"PROBECTL_OTLP_EXPORT_ENDPOINT": "https://collector.example.com:4318",
	})); err != nil {
		t.Fatalf("remote https OTLP export should load: %v", err)
	}

	// HTTP protocol + loopback http:// endpoint needs an explicit insecure opt-in.
	_, err = Load(envFunc(map[string]string{
		"PROBECTL_OTLP_EXPORT_PROTOCOL": "http",
		"PROBECTL_OTLP_EXPORT_ENDPOINT": "http://127.0.0.1:4318",
	}))
	if err == nil || !strings.Contains(err.Error(), "requires PROBECTL_OTLP_EXPORT_INSECURE=true") {
		t.Fatalf("implicit loopback plaintext OTLP export must be refused; got: %v", err)
	}
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_OTLP_EXPORT_PROTOCOL": "http",
		"PROBECTL_OTLP_EXPORT_ENDPOINT": "http://127.0.0.1:4318",
		"PROBECTL_OTLP_EXPORT_INSECURE": "true",
	})); err != nil {
		t.Fatalf("explicit loopback http OTLP export should load: %v", err)
	}

	// gRPC protocol + Insecure + remote => refused.
	_, err = Load(envFunc(map[string]string{
		"PROBECTL_OTLP_EXPORT_PROTOCOL": "grpc",
		"PROBECTL_OTLP_EXPORT_ENDPOINT": "collector.example.com:4317",
		"PROBECTL_OTLP_EXPORT_INSECURE": "true",
	}))
	if err == nil || !strings.Contains(err.Error(), "PROBECTL_OTLP_EXPORT_INSECURE is only allowed for a loopback") {
		t.Fatalf("remote insecure gRPC OTLP export must be refused; got: %v", err)
	}

	// gRPC protocol + Insecure + loopback => allowed.
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_OTLP_EXPORT_PROTOCOL": "grpc",
		"PROBECTL_OTLP_EXPORT_ENDPOINT": "localhost:4317",
		"PROBECTL_OTLP_EXPORT_INSECURE": "true",
	})); err != nil {
		t.Fatalf("loopback insecure gRPC OTLP export should load: %v", err)
	}
}

func TestOTLPExportPrivateCAConfiguration(t *testing.T) {
	shared := map[string]string{
		"PROBECTL_OTLP_EXPORT_PROTOCOL": "http",
		"PROBECTL_OTLP_EXPORT_ENDPOINT": "https://collector.example:4318/v1/metrics",
		"PROBECTL_OTLP_EXPORT_CA_FILE":  "/etc/probectl/collector-ca.pem",
	}
	cfg, err := Load(envFunc(shared))
	if err != nil {
		t.Fatalf("shared private CA config: %v", err)
	}
	if cfg.OTLPExportCAFile != shared["PROBECTL_OTLP_EXPORT_CA_FILE"] {
		t.Fatalf("shared private CA file = %q", cfg.OTLPExportCAFile)
	}
	shared["PROBECTL_OTLP_EXPORT_INSECURE"] = "true"
	if _, err := Load(envFunc(shared)); err == nil || !strings.Contains(err.Error(), "CA_FILE cannot be combined") {
		t.Fatalf("private CA with insecure transport must fail closed: %v", err)
	}
	delete(shared, "PROBECTL_OTLP_EXPORT_INSECURE")
	delete(shared, "PROBECTL_OTLP_EXPORT_ENDPOINT")
	if _, err := Load(envFunc(shared)); err == nil || !strings.Contains(err.Error(), "CA_FILE requires") {
		t.Fatalf("unused shared private CA must fail closed: %v", err)
	}
	perTenant := map[string]string{
		"PROBECTL_OTLP_EXPORT_TENANT_ENDPOINTS": `{"tenant-a":{"endpoint":"https://a.example:4318","protocol":"http","ca_file":"/etc/probectl/a-ca.pem"},"tenant-b":{"endpoint":"https://b.example:4318","protocol":"http","ca_file":"/etc/probectl/b-ca.pem"}}`,
	}
	cfg, err = Load(envFunc(perTenant))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OTLPExportTenantEndpoints["tenant-a"].CAFile != "/etc/probectl/a-ca.pem" || cfg.OTLPExportTenantEndpoints["tenant-b"].CAFile != "/etc/probectl/b-ca.pem" {
		t.Fatal("per-tenant private CA files were not kept separate")
	}
	perTenant["PROBECTL_OTLP_EXPORT_TENANT_ENDPOINTS"] = `{"tenant-a":{"endpoint":"http://127.0.0.1:4318","protocol":"http","insecure":true,"ca_file":"/etc/probectl/a-ca.pem"}}`
	if _, err := Load(envFunc(perTenant)); err == nil || !strings.Contains(err.Error(), "ca_file cannot be combined") {
		t.Fatalf("per-tenant private CA with insecure transport must fail closed: %v", err)
	}
}

// TestOTLPExportPerTenantEndpointsAndSharedRefusal pins RTP-06: a SHARED OTLP
// export endpoint re-exports every tenant's telemetry to one collector, so it is
// refused under the multi-tenant/regulated profiles (which must instead use the
// per-tenant, tenant-scoped map), while the single/sovereign profile keeps the
// shared endpoint (one tenant). The shared-refusal assertion is RED on the
// pre-fix code, where multi-tenant + a shared endpoint loaded cleanly.
func TestOTLPExportPerTenantEndpointsAndSharedRefusal(t *testing.T) {
	// multi-tenant + SHARED endpoint => refused (would cross tenants).
	env := durableTenantProfileEnv("multi-tenant")
	env["PROBECTL_OTLP_EXPORT_PROTOCOL"] = "http"
	env["PROBECTL_OTLP_EXPORT_ENDPOINT"] = "https://collector.example:4318"
	if _, err := Load(envFunc(env)); err == nil || !strings.Contains(err.Error(), "SHARED export endpoint and is refused") {
		t.Fatalf("multi-tenant must refuse a shared OTLP export endpoint; got: %v", err)
	}

	// multi-tenant + PER-TENANT endpoints => loads, and export is enabled.
	env = durableTenantProfileEnv("multi-tenant")
	env["PROBECTL_OTLP_EXPORT_TENANT_ENDPOINTS"] = `{"tenant-a":{"endpoint":"https://a.collector:4318","protocol":"http","token":"ta"},` +
		`"tenant-b":{"endpoint":"https://b.collector:4318","protocol":"http","token":"tb"}}`
	cfg, err := Load(envFunc(env))
	if err != nil {
		t.Fatalf("multi-tenant per-tenant endpoints should load: %v", err)
	}
	if n := len(cfg.OTLPExportTenantEndpoints); n != 2 {
		t.Fatalf("per-tenant endpoints parsed = %d, want 2", n)
	}
	if got := cfg.OTLPExportTenantEndpoints["tenant-a"].Endpoint; got != "https://a.collector:4318" {
		t.Fatalf("tenant-a endpoint = %q", got)
	}
	if !cfg.OTLPExportEnabled() {
		t.Fatal("per-tenant endpoints must enable OTLP export")
	}

	// per-tenant endpoint that is remote plaintext http => TLS refused (guardrail 12).
	env = durableTenantProfileEnv("regulated")
	env["PROBECTL_OTLP_EXPORT_TENANT_ENDPOINTS"] = `{"tenant-a":{"endpoint":"http://a.collector:4318","protocol":"http"}}`
	if _, err := Load(envFunc(env)); err == nil || !strings.Contains(err.Error(), "must be https://") {
		t.Fatalf("remote http per-tenant endpoint must be refused; got: %v", err)
	}

	// SHARED + PER-TENANT set together => mutually exclusive.
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_OTLP_EXPORT_PROTOCOL":         "http",
		"PROBECTL_OTLP_EXPORT_ENDPOINT":         "https://c.example:4318",
		"PROBECTL_OTLP_EXPORT_TENANT_ENDPOINTS": `{"tenant-a":{"endpoint":"https://a:4318","protocol":"http"}}`,
	})); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("shared + per-tenant endpoints must be mutually exclusive; got: %v", err)
	}

	// single/sovereign profile keeps the shared endpoint (one tenant, no crossing).
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_OTLP_EXPORT_PROTOCOL": "http",
		"PROBECTL_OTLP_EXPORT_ENDPOINT": "https://c.example:4318",
	})); err != nil {
		t.Fatalf("single profile shared OTLP export endpoint should still load: %v", err)
	}
}

// SCALE-001: remote-write batching defaults ON in prometheus mode (the
// default production ingest path must coalesce, not POST per result); stays
// OFF for memory mode; an explicit env always wins either way.
func TestRemoteWriteBatchDefaultsOnForPrometheus(t *testing.T) {
	// prometheus mode, no explicit flag => batching ON by default.
	cfg, err := Load(envFunc(map[string]string{
		"PROBECTL_TSDB_MODE": "prometheus",
		"PROBECTL_TSDB_URL":  "http://prom:9090",
	}))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.RemoteWriteBatchEnabled {
		t.Error("prometheus mode must default RemoteWriteBatchEnabled=true (SCALE-001)")
	}

	// memory mode => batching stays OFF (no remote-write to coalesce).
	cfg, err = Load(envFunc(nil))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.RemoteWriteBatchEnabled {
		t.Error("memory mode should not enable remote-write batching")
	}

	// Explicit disable wins even in prometheus mode.
	cfg, err = Load(envFunc(map[string]string{
		"PROBECTL_TSDB_MODE":                  "prometheus",
		"PROBECTL_TSDB_URL":                   "http://prom:9090",
		"PROBECTL_REMOTE_WRITE_BATCH_ENABLED": "false",
	}))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.RemoteWriteBatchEnabled {
		t.Error("explicit PROBECTL_REMOTE_WRITE_BATCH_ENABLED=false must override the prometheus default")
	}
}

// WIRE-001: strict tenant lanes (refuse the shared pooled lane for collector
// planes) default ON under multi-tenant/regulated and OFF under single.
func TestIngestStrictTenantLanesProfileDefault(t *testing.T) {
	cfg, err := Load(envFunc(nil)) // single
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.IngestStrictTenantLanes {
		t.Error("single profile: strict tenant lanes should default OFF")
	}
	for _, p := range []string{"multi-tenant", "regulated"} {
		cfg, err := Load(envFunc(durableTenantProfileEnv(p)))
		if err != nil {
			t.Fatalf("load %s: %v", p, err)
		}
		if !cfg.IngestStrictTenantLanes {
			t.Errorf("%s profile: strict tenant lanes should default ON (WIRE-001)", p)
		}
	}
	// Production-like profiles may not reopen the shared-lane forgery surface.
	env := durableTenantProfileEnv("regulated")
	env["PROBECTL_INGEST_STRICT_TENANT_LANES"] = "false"
	if _, err = Load(envFunc(env)); err == nil || !strings.Contains(err.Error(), "PROBECTL_INGEST_STRICT_TENANT_LANES=true") {
		t.Fatalf("regulated profile must reject strict-lane disablement, got %v", err)
	}
	env = durableTenantProfileEnv("multi-tenant")
	env["PROBECTL_INGEST_STRICT_TENANT_LANES"] = "false"
	if _, err = Load(envFunc(env)); err == nil || !strings.Contains(err.Error(), "PROBECTL_INGEST_STRICT_TENANT_LANES=true") {
		t.Fatalf("multi-tenant profile must reject strict-lane disablement, got %v", err)
	}
	// Single-tenant keeps the development/lightweight escape hatch.
	env = map[string]string{"PROBECTL_INGEST_STRICT_TENANT_LANES": "false"}
	cfg, err = Load(envFunc(env))
	if err != nil {
		t.Fatalf("single profile strict-lane false should load: %v", err)
	}
	if cfg.IngestStrictTenantLanes {
		t.Error("single profile should still allow strict tenant lanes to stay off")
	}
}

func TestAuditRetentionProfileDefaultsAndWatermarkRequirements(t *testing.T) {
	cfg, err := Load(envFunc(nil))
	if err != nil {
		t.Fatalf("single load: %v", err)
	}
	if cfg.AuditRetention != 0 {
		t.Fatalf("single profile AuditRetention = %v, want keep-forever 0", cfg.AuditRetention)
	}
	for _, profile := range []string{"multi-tenant", "regulated"} {
		t.Run(profile+" default is finite and export-watermarked", func(t *testing.T) {
			cfg, err := Load(envFunc(durableTenantProfileEnv(profile)))
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if cfg.AuditRetention != productionAuditRetentionDefault {
				t.Fatalf("AuditRetention = %v, want %v", cfg.AuditRetention, productionAuditRetentionDefault)
			}
			if cfg.AuditWORMDir == "" || cfg.WormSigningKeyFile == "" || !cfg.SIEMEnabled || cfg.SIEMEndpoint == "" {
				t.Fatalf("production audit retention must be backed by WORM+SIEM watermark config: %+v", cfg)
			}
		})
		t.Run(profile+" rejects disabled retention", func(t *testing.T) {
			env := durableTenantProfileEnv(profile)
			env["PROBECTL_AUDIT_RETENTION"] = "0"
			if _, err := Load(envFunc(env)); err == nil || !strings.Contains(err.Error(), "finite PROBECTL_AUDIT_RETENTION") {
				t.Fatalf("disabled audit retention should fail closed, got %v", err)
			}
		})
		t.Run(profile+" rejects missing export watermarks", func(t *testing.T) {
			env := durableTenantProfileEnv(profile)
			delete(env, "PROBECTL_AUDIT_WORM_DIR")
			delete(env, "PROBECTL_SIEM_ENDPOINT")
			if _, err := Load(envFunc(env)); err == nil ||
				!strings.Contains(err.Error(), "PROBECTL_AUDIT_WORM_DIR") ||
				!strings.Contains(err.Error(), "PROBECTL_SIEM_ENABLED=true and PROBECTL_SIEM_ENDPOINT") {
				t.Fatalf("missing WORM/SIEM watermark config should fail closed, got %v", err)
			}
		})
	}
}

func TestLogValueRedactsPassword(t *testing.T) {
	cfg := &Config{DatabaseURL: "postgres://probectl:supersecret@db:5432/probectl?sslmode=require&password=writerquerysecret&sslpassword=writersslsecret&application_name=control"}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("cfg", "config", cfg)
	out := buf.String()
	for _, secret := range []string{"supersecret", "writerquerysecret", "writersslsecret"} {
		if strings.Contains(out, secret) {
			t.Errorf("database credential leaked into logs: %s", out)
		}
	}
	if !strings.Contains(out, "xxxxx") {
		t.Errorf("expected redacted password marker; got: %s", out)
	}
	for _, metadata := range []string{"sslmode=require", "application_name=control"} {
		if !strings.Contains(out, metadata) {
			t.Errorf("non-secret database metadata %q was removed: %s", metadata, out)
		}
	}
}

func TestRedactedDatabaseURLsRedactQueryCredentials(t *testing.T) {
	cfg := &Config{
		DatabaseURL:     "postgres://writer@db:5432/probectl?sslmode=verify-full&password=writerquerysecret&application_name=control",
		DatabaseReadURL: "postgres://reader@read-db:5432/probectl?sslmode=require&sslpassword=readersslsecret&password=readerquerysecret&application_name=read-replica",
	}
	raw, err := json.Marshal(cfg.Redacted())
	if err != nil {
		t.Fatal(err)
	}
	out := string(raw)
	for _, secret := range []string{"writerquerysecret", "readersslsecret", "readerquerysecret"} {
		if strings.Contains(out, secret) {
			t.Errorf("database credential leaked into redacted config: %s", out)
		}
	}
	for _, metadata := range []string{"sslmode=verify-full", "sslmode=require", "application_name=control", "application_name=read-replica"} {
		if !strings.Contains(out, metadata) {
			t.Errorf("non-secret database metadata %q was removed: %s", metadata, out)
		}
	}
}

// TestRedactedEnvelopeKeySourceReflectsResolvedKeyring (RTO-06): the support
// bundle must report at-rest encryption as CONFIGURED whenever a deployment KEK
// is resolvable — from an explicit/KMS-injected env key OR the shipped-default
// key file (SEC-002) — and must label the source ("env" | "file" | "none")
// without ever reflecting the key value or the key-file path. Before the fix,
// Redacted read only EnvelopeKey, so the default file-backed KEK reported
// encryption OFF in the support bundle when it was actually ON.
func TestRedactedEnvelopeKeySourceReflectsResolvedKeyring(t *testing.T) {
	const keyValue = "SENTINEL-ENVELOPE-KEY-VALUE-do-not-leak"
	const keyFile = "/var/lib/probectl/SENTINEL-keyfile-path"
	cases := []struct {
		name           string
		cfg            Config
		wantConfigured bool
		wantSource     string
	}{
		{
			name:           "file only (shipped default)",
			cfg:            Config{EnvelopeKeyFile: keyFile},
			wantConfigured: true,
			wantSource:     "file",
		},
		{
			name:           "explicit env key",
			cfg:            Config{EnvelopeKey: keyValue},
			wantConfigured: true,
			wantSource:     "env",
		},
		{
			name:           "env key wins over file",
			cfg:            Config{EnvelopeKey: keyValue, EnvelopeKeyFile: keyFile},
			wantConfigured: true,
			wantSource:     "env",
		},
		{
			name:           "keyless",
			cfg:            Config{},
			wantConfigured: false,
			wantSource:     "none",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			red := cfg.Redacted()
			if got := red["envelope_key_configured"]; got != tc.wantConfigured {
				t.Errorf("envelope_key_configured = %v, want %v", got, tc.wantConfigured)
			}
			if got := red["envelope_key_source"]; got != tc.wantSource {
				t.Errorf("envelope_key_source = %v, want %q", got, tc.wantSource)
			}
			// The redacted snapshot must carry only the non-secret source label —
			// never the key material and never the key-file path.
			raw, err := json.Marshal(red)
			if err != nil {
				t.Fatal(err)
			}
			out := string(raw)
			if strings.Contains(out, keyValue) {
				t.Errorf("envelope key value leaked into redacted config: %s", out)
			}
			if strings.Contains(out, keyFile) {
				t.Errorf("envelope key-file path leaked into redacted config: %s", out)
			}
		})
	}
}

func TestOTLPConfig(t *testing.T) {
	// Disabled by default.
	cfg, err := Load(envFunc(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OTLPEnabled() {
		t.Error("OTLP should be disabled by default")
	}

	// Fully configured with legacy/bootstrap static tokens: enabled, tokens
	// parsed (whitespace trimmed).
	cfg, err = Load(envFunc(map[string]string{
		"PROBECTL_OTLP_GRPC_ADDR":     ":4317",
		"PROBECTL_OTLP_HTTP_ADDR":     ":4318",
		"PROBECTL_OTLP_TLS_CERT_FILE": "/c.pem",
		"PROBECTL_OTLP_TLS_KEY_FILE":  "/k.pem",
		// AUTHZ-27: static ingest tokens must clear the strength floor
		// (>= 32 chars of a real random secret); these are 64-char hex.
		"PROBECTL_OTLP_TOKENS": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90=tenant-a, f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f=tenant-b",
	}))
	if err != nil {
		t.Fatalf("valid OTLP config rejected: %v", err)
	}
	if !cfg.OTLPEnabled() {
		t.Error("OTLP should be enabled when address + TLS are set")
	}
	if len(cfg.OTLPTokens) != 2 ||
		cfg.OTLPTokens["a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"] != "tenant-a" ||
		cfg.OTLPTokens["f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f"] != "tenant-b" {
		t.Errorf("OTLPTokens = %v, want 2 trimmed entries", cfg.OTLPTokens)
	}

	// WIRE-003: DB-backed tokens can be the only token source. The receiver
	// starts with address+TLS and no static PROBECTL_OTLP_TOKENS; auth still
	// fails closed per request until the admin API creates DB tokens.
	cfg, err = Load(envFunc(map[string]string{
		"PROBECTL_OTLP_GRPC_ADDR":     ":4317",
		"PROBECTL_OTLP_TLS_CERT_FILE": "/c.pem",
		"PROBECTL_OTLP_TLS_KEY_FILE":  "/k.pem",
	}))
	if err != nil {
		t.Fatalf("DB-only OTLP config rejected: %v", err)
	}
	if !cfg.OTLPEnabled() {
		t.Error("OTLP should be enabled with address + TLS even when static tokens are absent")
	}
	if len(cfg.OTLPTokens) != 0 {
		t.Errorf("OTLPTokens = %v, want no static tokens", cfg.OTLPTokens)
	}

	// An address without TLS fails closed.
	if _, err := Load(envFunc(map[string]string{"PROBECTL_OTLP_GRPC_ADDR": ":4317"})); err == nil || !strings.Contains(err.Error(), "OTLP") {
		t.Errorf("OTLP address without TLS should fail, got %v", err)
	}

	// A malformed token entry is reported.
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_OTLP_GRPC_ADDR":     ":4317",
		"PROBECTL_OTLP_TLS_CERT_FILE": "/c.pem",
		"PROBECTL_OTLP_TLS_KEY_FILE":  "/k.pem",
		"PROBECTL_OTLP_TOKENS":        "missing-equals",
	})); err == nil || !strings.Contains(err.Error(), "PROBECTL_OTLP_TOKENS") {
		t.Errorf("a malformed OTLP token should fail with a tokens error, got %v", err)
	}

	// WIRE-004: first-party OTLP freshness is opt-in and requires a real key.
	cfg, err = Load(envFunc(map[string]string{
		"PROBECTL_OTLP_GRPC_ADDR":          ":4317",
		"PROBECTL_OTLP_TLS_CERT_FILE":      "/c.pem",
		"PROBECTL_OTLP_TLS_KEY_FILE":       "/k.pem",
		"PROBECTL_OTLP_FRESHNESS_HMAC_KEY": testSessionHMACKeyHex,
		"PROBECTL_OTLP_FRESHNESS_WINDOW":   "2m",
	}))
	if err != nil {
		t.Fatalf("OTLP freshness config rejected: %v", err)
	}
	if got := len(cfg.OTLPFreshnessHMACKey); got != crypto.KeySize {
		t.Fatalf("OTLPFreshnessHMACKey length = %d, want %d", got, crypto.KeySize)
	}
	if cfg.OTLPFreshnessWindow != 2*time.Minute {
		t.Fatalf("OTLPFreshnessWindow = %s, want 2m", cfg.OTLPFreshnessWindow)
	}
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_OTLP_GRPC_ADDR":          ":4317",
		"PROBECTL_OTLP_TLS_CERT_FILE":      "/c.pem",
		"PROBECTL_OTLP_TLS_KEY_FILE":       "/k.pem",
		"PROBECTL_OTLP_FRESHNESS_HMAC_KEY": "abcd",
	})); err == nil || !strings.Contains(err.Error(), "PROBECTL_OTLP_FRESHNESS_HMAC_KEY") {
		t.Errorf("short OTLP freshness key should fail, got %v", err)
	}
}

// TestOTLPTokenStrengthFloor pins AUTHZ-27: static PROBECTL_OTLP_TOKENS bearer
// tokens never expire, so config load imposes a strength floor and fails closed
// on a weak one. Reverting validateOTLPTokenStrength makes the short-token and
// degenerate-token cases accept, failing this test (non-vacuity).
func TestOTLPTokenStrengthFloor(t *testing.T) {
	base := map[string]string{
		"PROBECTL_OTLP_GRPC_ADDR":     ":4317",
		"PROBECTL_OTLP_TLS_CERT_FILE": "/c.pem",
		"PROBECTL_OTLP_TLS_KEY_FILE":  "/k.pem",
	}
	withTokens := func(v string) map[string]string {
		m := map[string]string{}
		for k, val := range base {
			m[k] = val
		}
		m["PROBECTL_OTLP_TOKENS"] = v
		return m
	}

	// RED pre-fix: a short token (< 32 chars) was accepted; now rejected.
	if _, err := Load(envFunc(withTokens("shorttok=tenant-a"))); err == nil ||
		!strings.Contains(err.Error(), "PROBECTL_OTLP_TOKENS") ||
		!strings.Contains(err.Error(), "guardrail 7.12") {
		t.Errorf("a short static OTLP token must be rejected with an error that names the setting, got %v", err)
	}

	// The rejection must not echo the secret value (guardrail 7.6).
	if _, err := Load(envFunc(withTokens("supersecretbuttooshort=tenant-a"))); err != nil &&
		strings.Contains(err.Error(), "supersecretbuttooshort") {
		t.Errorf("OTLP token rejection must not log the token value, got %v", err)
	}

	// A long-but-degenerate token clears the length floor but fails the
	// entropy guard (fail closed on low-variety secrets).
	degenerate := strings.Repeat("a", 48)
	if _, err := Load(envFunc(withTokens(degenerate + "=tenant-a"))); err == nil ||
		!strings.Contains(err.Error(), "PROBECTL_OTLP_TOKENS") {
		t.Errorf("a long-but-degenerate static OTLP token must be rejected, got %v", err)
	}

	// GREEN: a strong token (64-char hex, high entropy) is accepted.
	strong := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	cfg, err := Load(envFunc(withTokens(strong + "=tenant-a")))
	if err != nil {
		t.Fatalf("a strong static OTLP token was rejected: %v", err)
	}
	if cfg.OTLPTokens[strong] != "tenant-a" {
		t.Errorf("strong OTLP token not parsed: OTLPTokens = %v", cfg.OTLPTokens)
	}
}

func TestAIConfig(t *testing.T) {
	// Default: the in-process, air-gapped built-in model (no external endpoint).
	cfg, err := Load(envFunc(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AIModelProvider != "builtin" || cfg.AIModelEnabled() {
		t.Errorf("default should be the air-gapped builtin model, got provider=%q enabled=%v", cfg.AIModelProvider, cfg.AIModelEnabled())
	}
	if cfg.AIMaxEvidence != 50 {
		t.Errorf("AIMaxEvidence default = %d, want 50", cfg.AIMaxEvidence)
	}

	// A local Ollama endpoint enables the external-model path.
	cfg, err = Load(envFunc(map[string]string{
		"PROBECTL_AI_MODEL_PROVIDER": "ollama",
		"PROBECTL_AI_MODEL_ENDPOINT": "http://localhost:11434",
		"PROBECTL_AI_MODEL_NAME":     "llama3.1",
	}))
	if err != nil {
		t.Fatalf("valid ollama config rejected: %v", err)
	}
	if !cfg.AIModelEnabled() {
		t.Error("ollama provider should enable an external model")
	}
	if cfg.AIEgressAck != "" {
		t.Errorf("local loopback model should not need egress ack, got %q", cfg.AIEgressAck)
	}

	// A remote HTTPS endpoint still needs the explicit data-egress ack.
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_AI_MODEL_PROVIDER": "openai",
		"PROBECTL_AI_MODEL_ENDPOINT": "https://model.example.com",
		"PROBECTL_AI_MODEL_NAME":     "gpt-test",
	})); err == nil || !strings.Contains(err.Error(), "PROBECTL_AI_EGRESS_ACK") || strings.Contains(err.Error(), "U-013") {
		t.Errorf("remote https ai endpoint without egress ack should fail closed, got %v", err)
	}

	// A remote HTTPS endpoint is allowed only after the explicit data-egress ack.
	cfg, err = Load(envFunc(map[string]string{
		"PROBECTL_AI_MODEL_PROVIDER": "openai",
		"PROBECTL_AI_MODEL_ENDPOINT": "https://model.example.com",
		"PROBECTL_AI_MODEL_NAME":     "gpt-test",
		"PROBECTL_AI_EGRESS_ACK":     AIEgressAckPhrase,
	}))
	if err != nil {
		t.Fatalf("remote https ai config with egress ack rejected: %v", err)
	}
	if !cfg.AIModelEnabled() {
		t.Error("remote https provider should enable an external model")
	}

	// URL userinfo is an embedded credential. Reject it at config load without
	// copying either the username, password, or full endpoint into the error.
	for name, endpoint := range map[string]string{
		"remote":   "https://config-user:config-secret@model.example.com/v1",
		"loopback": "http://local-user:local-secret@localhost:11434",
	} {
		t.Run("credential-bearing endpoint "+name, func(t *testing.T) {
			_, err := Load(envFunc(map[string]string{
				"PROBECTL_AI_MODEL_PROVIDER": "openai",
				"PROBECTL_AI_MODEL_ENDPOINT": endpoint,
				"PROBECTL_AI_MODEL_NAME":     "gpt-test",
				"PROBECTL_AI_EGRESS_ACK":     AIEgressAckPhrase,
			}))
			if err == nil {
				t.Fatal("credential-bearing AI endpoint should fail closed")
			}
			for _, secret := range []string{"config-user", "config-secret", "local-user", "local-secret", endpoint} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("config error disclosed endpoint credential %q: %v", secret, err)
				}
			}
		})
	}

	// The egress ack is not a plaintext exemption: remote endpoints must be HTTPS.
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_AI_MODEL_PROVIDER": "openai",
		"PROBECTL_AI_MODEL_ENDPOINT": "http://model.example.com",
		"PROBECTL_AI_MODEL_NAME":     "gpt-test",
		"PROBECTL_AI_EGRESS_ACK":     AIEgressAckPhrase,
	})); err == nil || !strings.Contains(err.Error(), "PROBECTL_AI_MODEL_ENDPOINT must be https://") {
		t.Errorf("remote plaintext ai endpoint should fail closed, got %v", err)
	}

	// A non-builtin provider without an endpoint fails closed.
	if _, err := Load(envFunc(map[string]string{"PROBECTL_AI_MODEL_PROVIDER": "openai"})); err == nil || !strings.Contains(err.Error(), "PROBECTL_AI_MODEL_ENDPOINT") {
		t.Errorf("provider without endpoint should fail, got %v", err)
	}
	// An unknown provider is rejected by the enum.
	if _, err := Load(envFunc(map[string]string{"PROBECTL_AI_MODEL_PROVIDER": "skynet"})); err == nil {
		t.Error("unknown provider should be rejected")
	}
}

func TestMCPConfig(t *testing.T) {
	cfg, err := Load(envFunc(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MCPEnabled() {
		t.Error("MCP should be disabled by default")
	}
	if cfg.MCPRatePerMin != 120 {
		t.Errorf("MCPRatePerMin default = %d, want 120", cfg.MCPRatePerMin)
	}

	cfg, err = Load(envFunc(map[string]string{
		"PROBECTL_MCP_HTTP_ADDR":     ":8090",
		"PROBECTL_MCP_TLS_CERT_FILE": "/c.pem",
		"PROBECTL_MCP_TLS_KEY_FILE":  "/k.pem",
		"PROBECTL_MCP_RATE_PER_MIN":  "60",
	}))
	if err != nil {
		t.Fatalf("valid MCP config rejected: %v", err)
	}
	if !cfg.MCPEnabled() {
		t.Error("MCP should be enabled with an address + TLS")
	}
	if cfg.MCPRatePerMin != 60 {
		t.Errorf("MCPRatePerMin = %d, want 60", cfg.MCPRatePerMin)
	}

	// An address without TLS fails closed (never plaintext — guardrail 12).
	if _, err := Load(envFunc(map[string]string{"PROBECTL_MCP_HTTP_ADDR": ":8090"})); err == nil || !strings.Contains(err.Error(), "MCP") {
		t.Errorf("MCP address without TLS should fail, got %v", err)
	}
}

func TestThreatTLSConfig(t *testing.T) {
	cfg, err := Load(envFunc(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLSExpiryWarning <= 0 {
		t.Error("the TLS expiry window should default to a positive duration")
	}
	if cfg.CTEnabled {
		t.Error("CT correlation should be off by default (AUP / sovereignty)")
	}
	if cfg.CTEndpoint != "https://crt.sh" {
		t.Errorf("CT endpoint default = %q, want https://crt.sh", cfg.CTEndpoint)
	}

	cfg, err = Load(envFunc(map[string]string{
		"PROBECTL_TRUSTCTL_URL":       "https://trustctl.example",
		"PROBECTL_TLS_EXPIRY_WARNING": "240h",
		"PROBECTL_CT_ENABLED":         "true",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TrustctlURL != "https://trustctl.example" || !cfg.CTEnabled || cfg.TLSExpiryWarning.Hours() != 240 {
		t.Errorf("threat config = %+v", cfg)
	}

	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_CT_ENABLED":  "true",
		"PROBECTL_CT_ENDPOINT": "http://crt.example",
	})); err == nil || !strings.Contains(err.Error(), "PROBECTL_CT_ENDPOINT") {
		t.Fatalf("remote plaintext CT endpoint should fail closed, got %v", err)
	}
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_CT_ENABLED":  "true",
		"PROBECTL_CT_ENDPOINT": "http://127.0.0.1:8080",
	})); err != nil {
		t.Fatalf("loopback plaintext CT fixture should be allowed: %v", err)
	}
}

func TestSIEMRejectsPlaintextRemote(t *testing.T) {
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_SIEM_ENABLED":  "true",
		"PROBECTL_SIEM_ENDPOINT": "http://siem.example/ingest",
	})); err == nil || !strings.Contains(err.Error(), "PROBECTL_SIEM_ENDPOINT") {
		t.Fatalf("remote plaintext SIEM endpoint should fail closed, got %v", err)
	}
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_SIEM_ENABLED":  "true",
		"PROBECTL_SIEM_ENDPOINT": "http://localhost:18080/ingest",
	})); err != nil {
		t.Fatalf("loopback plaintext SIEM fixture should be allowed: %v", err)
	}
}

func TestFlowEnrichmentSourceConfig(t *testing.T) {
	cfg, err := Load(envFunc(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FlowEnrichGeoDB != "" || cfg.FlowEnrichRIRDir != "" || cfg.FlowEnrichIXP {
		t.Fatalf("enrichment sources must default off: geo=%q rir=%q ixp=%v",
			cfg.FlowEnrichGeoDB, cfg.FlowEnrichRIRDir, cfg.FlowEnrichIXP)
	}

	cfg, err = Load(envFunc(map[string]string{
		"PROBECTL_FLOW_ENRICH_ASN":      "true",
		"PROBECTL_FLOW_ENRICH_GEOIP_DB": "/data/GeoLite2-City.mmdb",
		"PROBECTL_FLOW_ENRICH_RIR_DIR":  "/data/rir",
		"PROBECTL_FLOW_ENRICH_IXP":      "true",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FlowEnrichGeoDB != "/data/GeoLite2-City.mmdb" || cfg.FlowEnrichRIRDir != "/data/rir" || !cfg.FlowEnrichIXP {
		t.Fatalf("overrides not applied: geo=%q rir=%q ixp=%v",
			cfg.FlowEnrichGeoDB, cfg.FlowEnrichRIRDir, cfg.FlowEnrichIXP)
	}

	// PeeringDB needs either the Cymru ASN source or an air-gapped local ASN file.
	_, err = Load(envFunc(map[string]string{"PROBECTL_FLOW_ENRICH_IXP": "true"}))
	if err == nil || !strings.Contains(err.Error(), "PROBECTL_FLOW_ENRICH_IXP") {
		t.Fatalf("IXP without ASN should fail closed, got %v", err)
	}
	cfg, err = Load(envFunc(map[string]string{
		"PROBECTL_FLOW_ENRICH_IXP":      "true",
		"PROBECTL_FLOW_ENRICH_ASN_FILE": "/data/asn.csv",
	}))
	if err != nil || !cfg.FlowEnrichIXP || cfg.FlowEnrichASN {
		t.Fatalf("IXP with local ASN file required outbound DNS opt-in: %+v (%v)", cfg, err)
	}
}

func TestAlertSMTPConfig(t *testing.T) {
	cfg, err := Load(envFunc(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AlertSMTPAddr != "" || cfg.AlertSMTPTLSMode != "starttls" {
		t.Fatalf("SMTP defaults: addr=%q mode=%q, want off/starttls", cfg.AlertSMTPAddr, cfg.AlertSMTPTLSMode)
	}

	cfg, err = Load(envFunc(map[string]string{
		"PROBECTL_ALERT_SMTP_ADDR":     "mail.example.test:465",
		"PROBECTL_ALERT_SMTP_FROM":     "probectl@example.test",
		"PROBECTL_ALERT_SMTP_TLS_MODE": "implicit",
		"PROBECTL_ALERT_SMTP_USERNAME": "alerts",
		"PROBECTL_ALERT_SMTP_PASSWORD": "secret://mail",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AlertSMTPAddr != "mail.example.test:465" || cfg.AlertSMTPTLSMode != "implicit" ||
		cfg.AlertSMTPUsername != "alerts" || cfg.AlertSMTPPassword != "secret://mail" {
		t.Fatalf("SMTP overrides not applied: %+v", cfg)
	}

	for name, env := range map[string]map[string]string{
		"addr without from": {"PROBECTL_ALERT_SMTP_ADDR": "mail.example.test:587"},
		"from without addr": {"PROBECTL_ALERT_SMTP_FROM": "probectl@example.test"},
		"username without password": {
			"PROBECTL_ALERT_SMTP_ADDR":     "mail.example.test:587",
			"PROBECTL_ALERT_SMTP_FROM":     "probectl@example.test",
			"PROBECTL_ALERT_SMTP_USERNAME": "alerts",
		},
		"plaintext mode rejected": {
			"PROBECTL_ALERT_SMTP_ADDR":     "mail.example.test:25",
			"PROBECTL_ALERT_SMTP_FROM":     "probectl@example.test",
			"PROBECTL_ALERT_SMTP_TLS_MODE": "none",
		},
	} {
		if _, err := Load(envFunc(env)); err == nil {
			t.Fatalf("%s: expected a config error", name)
		}
	}
}

func TestDurableS3ObjectStoreConfig(t *testing.T) {
	cfg, err := Load(envFunc(map[string]string{
		"PROBECTL_OBJECTSTORE_MODE":          "s3",
		"PROBECTL_OBJECTSTORE_S3_ENDPOINT":   "https://minio.example",
		"PROBECTL_OBJECTSTORE_S3_BUCKET":     "artifacts",
		"PROBECTL_OBJECTSTORE_S3_ACCESS_KEY": "access",
		"PROBECTL_OBJECTSTORE_S3_SECRET_KEY": "vault:kv/objectstore#secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ObjectStoreMode != "s3" || cfg.ObjectStoreS3Bucket != "artifacts" || cfg.ObjectStoreS3Region != "us-east-1" {
		t.Fatalf("object store config = %+v", cfg)
	}
	if _, err := Load(envFunc(map[string]string{"PROBECTL_OBJECTSTORE_MODE": "s3"})); err == nil {
		t.Fatal("partial S3 object-store config must fail closed")
	}
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_OBJECTSTORE_MODE": "s3", "PROBECTL_OBJECTSTORE_DIR": "/tmp/objects",
		"PROBECTL_OBJECTSTORE_S3_ENDPOINT": "https://minio.example", "PROBECTL_OBJECTSTORE_S3_BUCKET": "b",
		"PROBECTL_OBJECTSTORE_S3_ACCESS_KEY": "a", "PROBECTL_OBJECTSTORE_S3_SECRET_KEY": "s",
	})); err == nil {
		t.Fatal("ambiguous filesystem+S3 object-store config must fail closed")
	}
}

// TestDataPlaneCredentialFilesAcceptedShapes (DPR-044): the pooled file now
// coexists with routed planes when every plane names its own file, a plane on
// the pooled origin names the pooled file, and a loopback development plane
// may go without one.
func TestDataPlaneCredentialFilesAcceptedShapes(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{"own file per routed plane", map[string]string{
			"PROBECTL_OTELSTORE_MODE": "clickhouse", "PROBECTL_OTELSTORE_URL": "https://clickhouse.example:8443",
			"PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE": "/run/secrets/ch.json",
			"PROBECTL_DATAPLANES":                 "east=https://clickhouse-east.example:8443;west=https://clickhouse-west.example:8443",
			"PROBECTL_DATAPLANE_BASIC_AUTH_FILES": "east=/run/secrets/ch-east.json;west=/run/secrets/ch-west.json",
		}},
		{"plane on the pooled origin reuses the pooled file", map[string]string{
			"PROBECTL_OTELSTORE_MODE": "clickhouse", "PROBECTL_OTELSTORE_URL": "https://clickhouse.example:8443",
			"PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE": "/run/secrets/ch.json",
			"PROBECTL_DATAPLANES":                 "lab=https://clickhouse.example:8443",
			"PROBECTL_DATAPLANE_BASIC_AUTH_FILES": "lab=/run/secrets/ch.json",
		}},
		{"loopback development plane without a file", map[string]string{
			"PROBECTL_DATAPLANES": "dev=http://127.0.0.1:8123",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(envFunc(tc.env))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if files := cfg.DataPlaneBasicAuthFiles; len(tc.env["PROBECTL_DATAPLANE_BASIC_AUTH_FILES"]) > 0 && len(files) == 0 {
				t.Fatal("credential files were not parsed")
			}
		})
	}
}

// TestDurableLightweightBusPassesTheProductionProfiles (DPR-119): the
// production-like profiles refuse VOLATILE modes, and the word doing the work
// there is "volatile", not "lightweight". The durable lightweight transport is
// a supported production bus and must load in multi-tenant and regulated
// profiles exactly as Kafka does; the in-process one must still be refused.
func TestDurableLightweightBusPassesTheProductionProfiles(t *testing.T) {
	for _, profile := range []string{"multi-tenant", "regulated"} {
		t.Run(profile, func(t *testing.T) {
			env := durableTenantProfileEnv(profile)
			env["PROBECTL_BUS_MODE"] = "nats"
			env["PROBECTL_BUS_BROKERS"] = "tls://nats.example:4222"
			env["PROBECTL_INGEST_STRICT_TENANT_LANES"] = "true"
			cfg, err := Load(envFunc(env))
			if err != nil {
				t.Fatalf("the durable lightweight bus must be accepted by %s: %v", profile, err)
			}
			if cfg.BusMode != "nats" {
				t.Fatalf("bus mode = %q", cfg.BusMode)
			}
			// Its stream policy carries the documented defaults.
			if cfg.BusStreamMaxAge != 168*time.Hour || cfg.BusStreamReplicas != 1 || cfg.BusConsumerIdle != 168*time.Hour {
				t.Errorf("stream policy defaults = %v / %d / %v", cfg.BusStreamMaxAge, cfg.BusStreamReplicas, cfg.BusConsumerIdle)
			}
			if p := cfg.BusSecurity().Stream; p.MaxAge != cfg.BusStreamMaxAge || p.Replicas != cfg.BusStreamReplicas {
				t.Errorf("stream policy did not reach the bus: %+v", p)
			}

			// The volatile one is still refused by the same profile.
			volatile := durableTenantProfileEnv(profile)
			volatile["PROBECTL_BUS_MODE"] = "memory"
			volatile["PROBECTL_INGEST_STRICT_TENANT_LANES"] = "true"
			if _, err := Load(envFunc(volatile)); err == nil ||
				!strings.Contains(err.Error(), "PROBECTL_BUS_MODE=memory") {
				t.Errorf("the volatile bus must stay refused in %s, got %v", profile, err)
			}
		})
	}
}

func TestTrustctlURLRejectsPlaintextRemote(t *testing.T) {
	// WEB-14: the UI deep-links cert renewals to this base; a plaintext remote
	// base would send operators off-site over http, so it fails closed.
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_TRUSTCTL_URL": "http://phish.example",
	})); err == nil || !strings.Contains(err.Error(), "PROBECTL_TRUSTCTL_URL") {
		t.Fatalf("plaintext remote trustctl URL should fail closed, got %v", err)
	}
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_TRUSTCTL_URL": "https://trustctl.example",
	})); err != nil {
		t.Fatalf("https trustctl URL should be allowed: %v", err)
	}
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_TRUSTCTL_URL": "http://localhost:9999",
	})); err != nil {
		t.Fatalf("loopback plaintext trustctl fixture should be allowed: %v", err)
	}
}

// DPR-285: a ClickHouse lane with tenant scoping on reads tenants' rows only
// as the reader login, so its credential is required at config load; the
// reader credential is never the control credential, and never configured
// without a scoped lane to use it.
func TestClickHouseReaderCredentialConfig(t *testing.T) {
	scoped := func(extra map[string]string) map[string]string {
		env := map[string]string{
			"PROBECTL_OTELSTORE_MODE":           "clickhouse",
			"PROBECTL_OTELSTORE_URL":            "https://clickhouse.example:8443",
			"PROBECTL_OTELSTORE_TENANT_SCOPING": "true",
			"PROBECTL_OTELSTORE_READER_USER":    "probectl_reader",
		}
		for k, v := range extra {
			env[k] = v
		}
		return env
	}
	for _, tc := range []struct {
		name    string
		env     map[string]string
		wantErr string
	}{
		{name: "scoped lane without the reader credential refuses", env: scoped(nil),
			wantErr: "requires PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE"},
		{name: "scoped lane with the reader credential loads", env: scoped(map[string]string{
			"PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE":        "/run/secrets/ch.json",
			"PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE": "/run/secrets/ch-reader.json",
		})},
		{name: "the reader credential cannot be the control credential", env: scoped(map[string]string{
			"PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE":        "/run/secrets/ch.json",
			"PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE": "/run/secrets/./ch.json",
		}), wantErr: "must not be PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE"},
		{name: "a reader credential with no scoped lane refuses", env: map[string]string{
			"PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE": "/run/secrets/ch-reader.json",
		}, wantErr: "requires a ClickHouse-backed store with *_TENANT_SCOPING=true"},
		{name: "scoping on a memory lane needs no reader credential", env: map[string]string{
			"PROBECTL_FLOWSTORE_TENANT_SCOPING": "true",
			"PROBECTL_FLOWSTORE_READER_USER":    "probectl_reader",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(envFunc(tc.env))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("load: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestFlowIXPrefixLocalConfigKeepsNoEgressAndPositiveFreshness(t *testing.T) {
	cfg, err := Load(envFunc(nil))
	if err != nil || cfg.FlowEnrichIXPrefixFile != "" || cfg.FlowEnrichIXPrefixMaxAge != 24*time.Hour {
		t.Fatal("IX prefix source is not opt-in", cfg, err)
	}
	cfg, err = Load(envFunc(map[string]string{"PROBECTL_FLOW_ENRICH_IX_PREFIX_FILE": "/data/ixpfx.json", "PROBECTL_FLOW_ENRICH_IX_PREFIX_MAX_AGE": "48h"}))
	if err != nil || cfg.FlowEnrichIXPrefixFile != "/data/ixpfx.json" || cfg.FlowEnrichIXPrefixMaxAge != 48*time.Hour || cfg.FlowEnrichASN || cfg.FlowEnrichIXP {
		t.Fatal("local IX source enabled outbound prerequisites", cfg, err)
	}
	for _, value := range []string{"0s", "-1h"} {
		if _, err := Load(envFunc(map[string]string{"PROBECTL_FLOW_ENRICH_IX_PREFIX_MAX_AGE": value})); err == nil {
			t.Fatal("nonpositive IX source freshness was accepted", value)
		}
	}
}

func TestSupportBundleSecretInventoryCoversConfiguredCredentialClasses(t *testing.T) {
	cfg := &Config{
		MigrateDatabaseURL:        "postgres://migrator:migrate-secret@db/probectl",
		KeyDatabaseURL:            "postgres://key-reader@db/probectl?password=key-url-secret",
		KeyDatabasePassword:       "key-password-secret",
		EnvelopeOpenerKeys:        "old=opener-secret",
		MetricsScrapeToken:        "scrape-token-secret",
		BusSASLPassword:           "bus-password-secret",
		WormSigningKey:            "worm-signing-secret",
		IRUnlockKey:               "ir-unlock-secret",
		ObjectStoreS3SecretKey:    "s3-key-secret",
		ObjectStoreS3SessionToken: "s3-session-secret",
		AlertSMTPPassword:         "smtp-password-secret",
		OTLPExportToken:           "otlp-export-secret",
		SessionHMACKey:            []byte("session-key-material"),
		OTLPFreshnessHMACKey:      []byte("freshness-key-material"),
		OTLPTokens:                map[string]string{"otlp-ingest-secret": "tenant-a"},
		OTLPExportTenantEndpoints: map[string]OTLPExportTarget{"tenant-a": {Token: "tenant-export-secret", Endpoint: "https://tenant-secret.example/otlp"}},
		SyslogSources:             []SyslogSourceConfig{{HMACSecret: "syslog-source-secret"}},
		ChangeWebhooks:            map[string]ChangeWebhook{"change": {Secret: "change-webhook-secret"}},
		NotifyConnectors:          []NotifyConnector{{Secret: "notify-connector-secret", Endpoint: "https://hooks.example/connector-secret"}},
		NotifyInbound:             map[string]NotifyInbound{"inbound": {Secret: "notify-inbound-secret"}},
	}
	values := make(map[string]bool)
	for _, value := range cfg.SupportBundleSecretValues() {
		values[value] = true
	}
	for _, want := range []string{
		"migrate-secret", "key-url-secret", "key-password-secret", "opener-secret",
		"scrape-token-secret", "bus-password-secret", "worm-signing-secret", "ir-unlock-secret",
		"s3-key-secret", "s3-session-secret", "smtp-password-secret", "otlp-export-secret",
		"otlp-ingest-secret", "tenant-export-secret", "syslog-source-secret",
		"change-webhook-secret", "notify-connector-secret", "notify-inbound-secret",
		"https://tenant-secret.example/otlp", "https://hooks.example/connector-secret",
		hex.EncodeToString(cfg.SessionHMACKey),
		hex.EncodeToString(cfg.OTLPFreshnessHMACKey),
	} {
		if !values[want] {
			t.Fatalf("support bundle scrub inventory omitted a configured credential class")
		}
	}
}

// Asynchronous replication cannot promise that nothing is lost, so no target is
// reported until the operator states one.
func TestRPOTargetFollowsTheReplicationMode(t *testing.T) {
	for _, tc := range []struct {
		mode, rpo string
		want      float64
	}{{"", "", -1}, {"async", "", -1}, {"async", "30", 30}, {"sync", "", 0}, {"sync", "5", 5}} {
		cfg, err := Load(func(key string) string {
			switch key {
			case "PROBECTL_REPLICATION_MODE":
				return tc.mode
			case "PROBECTL_RPO_SECONDS":
				return tc.rpo
			case "PROBECTL_SESSION_HMAC_KEY":
				return strings.Repeat("ab", 32)
			case "PROBECTL_DATABASE_URL":
				return "postgres://probectl@db.example.test:5432/probectl?sslmode=verify-full"
			}
			return ""
		})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.RPOSeconds != tc.want {
			t.Errorf("mode %q target %q: %v, want %v", tc.mode, tc.rpo, cfg.RPOSeconds, tc.want)
		}
	}
}
