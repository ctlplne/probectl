// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package config

import (
	"strings"
	"testing"
)

// The provider's audit stream has a destination of its own, over a channel that
// proves who is at the other end.
func TestProviderSIEMNeedsItsOwnTrustedDestination(t *testing.T) {
	const own = "https://soc.provider.example/ingest"
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string // empty: it loads
	}{
		{"its own endpoint", map[string]string{"PROBECTL_SIEM_PROVIDER_ENDPOINT": own, "PROBECTL_SIEM_PROVIDER_TOKEN": "placeholder-value"}, ""},
		{"none", nil, ""},
		{"the tenants' endpoint", map[string]string{"PROBECTL_SIEM_ENABLED": "true", "PROBECTL_SIEM_ENDPOINT": own, "PROBECTL_SIEM_PROVIDER_ENDPOINT": "https://SOC.provider.example/ingest/"}, "must not be PROBECTL_SIEM_ENDPOINT"},
		{"plain http", map[string]string{"PROBECTL_SIEM_PROVIDER_ENDPOINT": "http://soc.provider.example/ingest"}, "PROBECTL_SIEM_PROVIDER_ENDPOINT"},
		{"a token without an endpoint", map[string]string{"PROBECTL_SIEM_PROVIDER_TOKEN": "placeholder-value"}, "need PROBECTL_SIEM_PROVIDER_ENDPOINT"},
		{"an unreadable CA file", map[string]string{"PROBECTL_SIEM_PROVIDER_ENDPOINT": own, "PROBECTL_SIEM_PROVIDER_CA_FILE": "/no/such/file"}, "PROBECTL_SIEM_PROVIDER_CA_FILE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(envFunc(tc.env))
			switch {
			case tc.want == "" && err != nil:
				t.Fatal(err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("loads with %v, want an error naming %s", err, tc.want)
			case tc.env != nil && tc.want == "" && cfg.SIEMProviderEndpoint != own:
				t.Fatalf("endpoint = %q", cfg.SIEMProviderEndpoint)
			}
		})
	}
}
