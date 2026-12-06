// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"strings"
	"testing"
)

func TestEnvelopeMaintenanceConfigRequiresSeparateVerifiedCredential(t *testing.T) {
	base := map[string]string{
		"PROBECTL_ENVELOPE_MAINTENANCE_DATABASE_URL": "postgres://probectl_envelope_maintenance@db:5432/probectl?sslmode=verify-full",
		"PROBECTL_ENVELOPE_MAINTENANCE_PASSWORD":     "separate-password",
	}
	for _, tc := range []struct{ name, key, value, reason string }{
		{"missing password", "PROBECTL_ENVELOPE_MAINTENANCE_PASSWORD", "", "separate"},
		{"app login", "PROBECTL_ENVELOPE_MAINTENANCE_DATABASE_URL", "postgres://probectl_app@db/probectl?sslmode=verify-full", "dedicated"},
		{"password in URL", "PROBECTL_ENVELOPE_MAINTENANCE_DATABASE_URL", "postgres://probectl_envelope_maintenance:leaked@db/probectl?sslmode=verify-full", "password"},
		{"query password", "PROBECTL_ENVELOPE_MAINTENANCE_DATABASE_URL", "postgres://probectl_envelope_maintenance@db/probectl?sslmode=verify-full&password=leaked", "password"},
		{"host override", "PROBECTL_ENVELOPE_MAINTENANCE_DATABASE_URL", "postgres://probectl_envelope_maintenance@db/probectl?sslmode=verify-full&host=other", "override"},
		{"user override", "PROBECTL_ENVELOPE_MAINTENANCE_DATABASE_URL", "postgres://probectl_envelope_maintenance@db/probectl?sslmode=verify-full&user=probectl", "override"},
		{"plaintext", "PROBECTL_ENVELOPE_MAINTENANCE_DATABASE_URL", "postgres://probectl_envelope_maintenance@db/probectl?sslmode=disable", "verify-full"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := make(map[string]string, len(base))
			for k, v := range base {
				input[k] = v
			}
			input[tc.key] = tc.value
			_, err := loadEnvelopeMaintenanceConfig(func(key string) string { return input[key] })
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("error = %v, want %s", err, tc.reason)
			}
		})
	}
	if _, err := loadEnvelopeMaintenanceConfig(func(key string) string { return base[key] }); err != nil {
		t.Fatal(err)
	}
}
