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

func TestDeploymentOIDCURLsFailAtConfigLoad(t *testing.T) {
	for _, tc := range []struct {
		name, key, value string
	}{
		{"HTTP issuer", "PROBECTL_OIDC_ISSUER", "http://idp.example.test/dex"},
		{"HTTP redirect", "PROBECTL_OIDC_REDIRECT_URL", "http://probectl.example.test/auth/callback"},
		{"issuer credentials", "PROBECTL_OIDC_ISSUER", "https://user:pass@idp.example.test/dex"},
		{"redirect fragment", "PROBECTL_OIDC_REDIRECT_URL", "https://probectl.example.test/auth/callback#frag"},
		{"issuer whitespace", "PROBECTL_OIDC_ISSUER", " https://idp.example.test/dex"},
		{"issuer missing host", "PROBECTL_OIDC_ISSUER", "https://:8443/dex"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := singleOIDCSessionEnv()
			env[tc.key] = tc.value
			_, err := Load(envFunc(env))
			if err == nil || !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("Load accepted invalid %s %q: %v", tc.key, tc.value, err)
			}
		})
	}

	env := singleOIDCSessionEnv()
	env["PROBECTL_OIDC_ISSUER"] = "https://127.0.0.1:8443/dex"
	if _, err := Load(envFunc(env)); err != nil {
		t.Fatalf("operator-owned private HTTPS IdP was rejected: %v", err)
	}
}

func TestDeploymentOIDCConfigurationIsCompleteAtStartup(t *testing.T) {
	keys := []string{"PROBECTL_OIDC_ISSUER", "PROBECTL_OIDC_CLIENT_ID", "PROBECTL_OIDC_CLIENT_SECRET", "PROBECTL_OIDC_REDIRECT_URL"}
	for _, missing := range keys {
		t.Run(missing, func(t *testing.T) {
			env := singleOIDCSessionEnv()
			delete(env, missing)
			_, err := Load(envFunc(env))
			if err == nil || !strings.Contains(err.Error(), missing) {
				t.Fatalf("incomplete deployment OIDC configuration booted without %s: %v", missing, err)
			}
		})
	}
	if _, err := Load(envFunc(singleOIDCSessionEnv())); err != nil {
		t.Fatalf("complete deployment IdP rejected: %v", err)
	}
}
