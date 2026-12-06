// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package config

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestResolveSecretRefs(t *testing.T) {
	resolve := func(_ context.Context, raw string) (string, error) {
		switch raw {
		case "vault:kv/sso#client_secret":
			return "oidc-resolved", nil
		case "aws:prod/cmdb#password":
			return "cmdb-resolved", nil
		case "vault:kv/hooks#hmac":
			return strings.Repeat("r", minWebhookSecretBytes), nil
		default:
			return raw, nil // literals pass through
		}
	}
	c := &Config{
		OIDCClientSecret: "vault:kv/sso#client_secret",
		CMDBSecret:       "aws:prod/cmdb#password",
		AIModelToken:     "plain-token", // literal stays as-is
		ChangeWebhooks: map[string]ChangeWebhook{
			"gh": {TenantID: "t1", Provider: "github", Secret: "vault:kv/hooks#hmac"},
		},
		NotifyConnectors: []NotifyConnector{
			{TenantID: "t1", Provider: "pagerduty", Secret: "vault:kv/hooks#hmac"},
		},
		NotifyInbound: map[string]NotifyInbound{
			"snow": {TenantID: "t1", Provider: "servicenow", Secret: "vault:kv/hooks#hmac"},
		},
		ObjectStoreS3SecretKey: "vault:kv/hooks#hmac",
	}
	if err := c.ResolveSecretRefs(context.Background(), resolve); err != nil {
		t.Fatal(err)
	}
	if c.OIDCClientSecret != "oidc-resolved" || c.CMDBSecret != "cmdb-resolved" {
		t.Fatalf("scalar fields not resolved: oidc=%q cmdb=%q", c.OIDCClientSecret, c.CMDBSecret)
	}
	if c.AIModelToken != "plain-token" {
		t.Fatalf("literal mutated: %q", c.AIModelToken)
	}
	if c.ChangeWebhooks["gh"].Secret != strings.Repeat("r", minWebhookSecretBytes) ||
		c.NotifyConnectors[0].Secret != strings.Repeat("r", minWebhookSecretBytes) ||
		c.NotifyInbound["snow"].Secret != strings.Repeat("r", minWebhookSecretBytes) || c.ObjectStoreS3SecretKey != strings.Repeat("r", minWebhookSecretBytes) {
		t.Fatalf("collection secrets not resolved: %+v %+v %+v",
			c.ChangeWebhooks["gh"], c.NotifyConnectors[0], c.NotifyInbound["snow"])
	}
}

func TestResolveSecretRefsFailsClosed(t *testing.T) {
	resolve := func(context.Context, string) (string, error) {
		return "", fmt.Errorf("secrets: resolve vault:kv/sso#…: backend unavailable")
	}
	c := &Config{SIEMToken: "vault:kv/siem#token"}
	err := c.ResolveSecretRefs(context.Background(), resolve)
	if err == nil {
		t.Fatal("backend failure must abort startup (fail closed)")
	}
	// The error names the FIELD, never the secret; the ref fragment stays redacted.
	if !strings.Contains(err.Error(), "PROBECTL_SIEM_TOKEN") || strings.Contains(err.Error(), "#token") {
		t.Fatalf("error shape: %v", err)
	}
}

// A long vault locator does not make the HMAC material strong. The floor must
// be checked after resolving, while a short locator to a strong secret remains
// usable (docs/guardrails.md G7-6).
func TestResolvedInboundWebhookSecretFloor(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cfg   Config
		field string
	}{
		{"change", Config{ChangeWebhooks: map[string]ChangeWebhook{
			"change-id": {Secret: "vault:long/path/to/weak/inbound/secret#value"},
		}}, "PROBECTL_CHANGE_WEBHOOKS[change-id]"},
		{"notify", Config{NotifyInbound: map[string]NotifyInbound{
			"notify-id": {Secret: "vault:long/path/to/weak/inbound/secret#value"},
		}}, "PROBECTL_NOTIFY_INBOUND[notify-id]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.ResolveSecretRefs(context.Background(), func(context.Context, string) (string, error) {
				return "weak", nil
			})
			if err == nil || !strings.Contains(err.Error(), tc.field) || strings.Contains(err.Error(), "weak") || strings.Contains(err.Error(), "vault:") {
				t.Fatalf("resolved short HMAC secret must fail without value/ref disclosure: %v", err)
			}
		})
	}

	for _, tc := range []struct{ key, provider string }{
		{"PROBECTL_CHANGE_WEBHOOKS", "generic"},
		{"PROBECTL_NOTIFY_INBOUND", "servicenow"},
	} {
		cfg, err := Load(envFunc(map[string]string{tc.key: "id:11111111-1111-1111-1111-111111111111:" + tc.provider + ":vault:hook#h"}))
		if err != nil {
			t.Fatalf("short secret reference in %s rejected before resolution: %v", tc.key, err)
		}
		if err := cfg.ResolveSecretRefs(context.Background(), func(context.Context, string) (string, error) {
			return strings.Repeat("r", minWebhookSecretBytes), nil
		}); err != nil {
			t.Fatalf("strong resolved HMAC secret in %s rejected: %v", tc.key, err)
		}
	}
}
