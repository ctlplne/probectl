// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"strings"
	"testing"
	"time"
)

func TestAuditMaintenanceConfigRejectsSharedOrWeakCredentialPath(t *testing.T) {
	base := map[string]string{
		"PROBECTL_AUDIT_MAINTENANCE_DATABASE_URL": "postgres://probectl_audit_maintenance@db:5432/probectl?sslmode=verify-full&sslrootcert=/certs/ca.crt",
		"PROBECTL_AUDIT_MAINTENANCE_PASSWORD":     "separate-password",
		"PROBECTL_AUDIT_WORM_DIR":                 "/worm",
		"PROBECTL_WORM_SIGNING_KEY_FILE":          "/keys/worm.pem",
	}
	get := func(m map[string]string) func(string) string { return func(key string) string { return m[key] } }
	for _, tc := range []struct{ name, key, value, reason string }{
		{"missing password", "PROBECTL_AUDIT_MAINTENANCE_PASSWORD", "", "separate"},
		{"app login", "PROBECTL_AUDIT_MAINTENANCE_DATABASE_URL", "postgres://probectl_runtime@db/probectl?sslmode=verify-full", "probectl_audit_maintenance"},
		{"password in URL", "PROBECTL_AUDIT_MAINTENANCE_DATABASE_URL", "postgres://probectl_audit_maintenance:leaked@db/probectl?sslmode=verify-full", "embedded password"},
		{"plaintext", "PROBECTL_AUDIT_MAINTENANCE_DATABASE_URL", "postgres://probectl_audit_maintenance@db/probectl?sslmode=disable", "verify-full"},
		{"missing root", "PROBECTL_AUDIT_MAINTENANCE_DATABASE_URL", "postgres://probectl_audit_maintenance@db/probectl?sslmode=verify-full", "sslrootcert"},
		{"no WORM key", "PROBECTL_WORM_SIGNING_KEY_FILE", "", "WORM"},
		{"disabled retention", "PROBECTL_AUDIT_RETENTION", "0", "positive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := make(map[string]string, len(base)+1)
			for k, v := range base {
				input[k] = v
			}
			input[tc.key] = tc.value
			_, err := loadAuditMaintenanceConfig(get(input))
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("error = %v, want %s", err, tc.reason)
			}
		})
	}
	cfg, err := loadAuditMaintenanceConfig(get(base))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.window != 365*24*time.Hour || cfg.floor != 30*24*time.Hour || cfg.siemIdentity != "clear" {
		t.Fatalf("unexpected maintenance defaults: %+v", cfg)
	}
}

func TestAuditMaintenanceConfigRejectsURLQueryOverrides(t *testing.T) {
	base := map[string]string{
		"PROBECTL_AUDIT_MAINTENANCE_PASSWORD": "separate-password",
		"PROBECTL_AUDIT_WORM_DIR":             "/worm",
		"PROBECTL_WORM_SIGNING_KEY_FILE":      "/keys/worm.pem",
	}
	const prefix = "postgres://probectl_audit_maintenance@trusted.example/probectl?sslmode=verify-full&sslrootcert=/certs/ca.crt"
	for _, tc := range []struct{ name, suffix string }{
		{"host", "&host=override.example"},
		{"hostaddr", "&hostaddr=192.0.2.4"},
		{"user", "&user=probectl_runtime"},
		{"service", "&service=other"},
		{"password", "&password=embedded"},
		{"duplicate sslmode", "&sslmode=disable"},
		{"duplicate root", "&sslrootcert=/tmp/other.crt"},
		{"unapproved option", "&options=-csearch_path%3Dpublic"},
		{"fragment", "#override"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := make(map[string]string, len(base)+1)
			for k, v := range base {
				input[k] = v
			}
			input["PROBECTL_AUDIT_MAINTENANCE_DATABASE_URL"] = prefix + tc.suffix
			if _, err := loadAuditMaintenanceConfig(func(key string) string { return input[key] }); err == nil {
				t.Fatal("audit maintenance accepted URL query/fragment override")
			}
		})
	}
}

func TestAuditMaintenanceCommandLoadsOnlyWorkerConfig(t *testing.T) {
	t.Setenv("PROBECTL_AUDIT_MAINTENANCE_DATABASE_URL", "")
	t.Setenv("PROBECTL_AUDIT_MAINTENANCE_PASSWORD", "")
	t.Setenv("PROBECTL_SESSION_HMAC_KEY", "")
	t.Setenv("PROBECTL_ENVELOPE_KEY", "")
	for _, cmd := range []string{"audit-retention", "audit-retention-check"} {
		err := run(cmd)
		if err == nil || !strings.Contains(err.Error(), "separate database URL and password") {
			t.Fatalf("%s loaded request-serving config before worker credentials: %v", cmd, err)
		}
	}
}
