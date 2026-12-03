// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

func TestCMDBNetBoxTenantMapConfiguration(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	const key = "PROBECTL_CMDB_NETBOX_TENANT_MAP"
	cfg, err := Load(envFunc(map[string]string{key: `{"` + tenant + `":"7"}`}))
	if err != nil || cfg.CMDBNetBoxTenantMap[tenant] != "7" {
		t.Fatalf("valid NetBox mapping was not loaded: %v", err)
	}
	for _, raw := range []string{`null`, `{"tenant":"7"}`, `{"` + tenant + `":"7","` + tenant + `":"8"}`} {
		if _, err := Load(envFunc(map[string]string{key: raw})); err == nil || !strings.Contains(err.Error(), key) {
			t.Fatalf("unsafe NetBox mapping accepted: %s: %v", raw, err)
		}
	}
}

func TestServiceNowCMDBRequiresOneCanonicalTenant(t *testing.T) {
	const key = "PROBECTL_CMDB_SERVICENOW_TENANT_ID"
	const owner = "39a4484d-e5df-43ab-ba09-5bb84bd87642"
	for _, test := range []struct {
		name, profile, configured, want string
	}{
		{"existing single", "single", "", "00000000-0000-0000-0000-000000000001"},
		{"explicit single", "single", owner, owner},
		{"one multi-tenant owner", "multi-tenant", owner, owner},
		{"unbound multi-tenant", "multi-tenant", "", ""},
		{"unbound regulated", "regulated", "", ""},
		{"zero UUID", "single", "00000000-0000-0000-0000-000000000000", ""},
		{"noncanonical UUID", "single", strings.ToUpper(owner), ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &Config{CMDBProvider: "servicenow", DeploymentProfile: test.profile, CMDBServiceNowTenantID: test.configured}
			var l loader
			validateServiceNowTenant(&l, cfg)
			if test.want == "" {
				if len(l.errs) != 1 || !strings.Contains(l.errs[0].Error(), key) {
					t.Fatalf("unsafe credential binding accepted: %v", l.errs)
				}
				return
			}
			if len(l.errs) != 0 || cfg.ServiceNowCMDBTenant().String() != test.want {
				t.Fatalf("valid credential binding refused: %v", l.errs)
			}
		})
	}
	cfg, err := Load(envFunc(map[string]string{key: owner, "PROBECTL_CMDB_PROVIDER": "servicenow",
		"PROBECTL_CMDB_URL": "https://cmdb.example", "PROBECTL_CMDB_SECRET": "test-user:test-password"}))
	if err != nil || cfg.ServiceNowCMDBTenant().String() != owner {
		t.Fatalf("explicit ServiceNow environment binding was not loaded: %v", err)
	}
}

func TestCMDBCompleteLookupCapacityProfiles(t *testing.T) {
	cfg, err := Load(envFunc(nil))
	if err != nil || cfg.CMDBLookupTimeout != 15*time.Second || cfg.CMDBResponseBytes != 4<<20 || cfg.CMDBMemoryBytes != 512<<20 {
		t.Fatal("complete lookup default profile drifted", err)
	}
	cfg, err = Load(envFunc(map[string]string{"PROBECTL_CMDB_LOOKUP_TIMEOUT": "25h", "PROBECTL_CMDB_MAX_RESPONSE_BYTES": "67108864", "PROBECTL_CMDB_MEMORY_BYTES": "4294967296"}))
	if err != nil || cfg.CMDBLookupTimeout != 25*time.Hour || cfg.CMDBResponseBytes != 64<<20 || cfg.CMDBMemoryBytes != 4<<30 {
		t.Fatal("larger finite complete lookup profile refused", err)
	}
	for _, key := range []string{"PROBECTL_CMDB_LOOKUP_TIMEOUT", "PROBECTL_CMDB_MAX_RESPONSE_BYTES", "PROBECTL_CMDB_MEMORY_BYTES"} {
		for _, value := range []string{"0", "-1"} {
			if _, err := Load(envFunc(map[string]string{key: value})); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("nonpositive operation admission accepted: %s=%s err=%v", key, value, err)
			}
		}
	}
}

func TestCMDBEndpointRefusesURLCredentialsAndSecretCarriers(t *testing.T) {
	for _, provider := range []string{"netbox", "servicenow"} {
		for _, endpoint := range []string{
			"https://user:private-pass@cmdb.example",
			"https://cmdb.example?token=private-token",
			"https://cmdb.example?", "https://cmdb.example#private-token",
			"https://", "http://cmdb.example",
		} {
			_, err := Load(envFunc(map[string]string{"PROBECTL_CMDB_PROVIDER": provider,
				"PROBECTL_CMDB_URL": endpoint, "PROBECTL_CMDB_SECRET": "test-token"}))
			if err == nil || !strings.Contains(err.Error(), "PROBECTL_CMDB_URL") ||
				strings.Contains(err.Error(), "private-pass") || strings.Contains(err.Error(), "private-token") {
				t.Fatal("unsafe CMDB endpoint was accepted or its credential reached a validation error")
			}
		}
	}
	for _, endpoint := range []string{"https://cmdb.example/netbox", "http://127.0.0.1:18443"} {
		if _, err := Load(envFunc(map[string]string{"PROBECTL_CMDB_PROVIDER": "netbox",
			"PROBECTL_CMDB_URL": endpoint, "PROBECTL_CMDB_SECRET": "test-token"})); err != nil {
			t.Fatalf("safe CMDB endpoint rejected: %v", err)
		}
	}
}

// TestCMDBCAFileFailsClosed pins the CMDB trust bundle: a valid bundle loads
// beside a provider, a missing or certificate-less one refuses startup, and a
// bundle with no provider to use it is a misconfiguration.
func TestCMDBCAFileFailsClosed(t *testing.T) {
	dir := t.TempDir()
	ca, err := crypto.GenerateCA("probectl-test-cmdb-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	good, empty := filepath.Join(dir, "cmdb-ca.pem"), filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(good, ca.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(empty, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const key = "PROBECTL_CMDB_CA_FILE"
	env := func(caFile string) func(string) string {
		return envFunc(map[string]string{"PROBECTL_CMDB_PROVIDER": "netbox", "PROBECTL_CMDB_URL": "https://netbox.internal.example",
			"PROBECTL_CMDB_SECRET": "read-only-token", key: caFile})
	}
	for _, bad := range []string{filepath.Join(dir, "missing.pem"), empty} {
		if _, err := Load(env(bad)); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s=%s must refuse startup naming the key, got %v", key, filepath.Base(bad), err)
		}
	}
	cfg, err := Load(env(good))
	if err != nil {
		t.Fatalf("a valid CMDB CA bundle was refused: %v", err)
	}
	if cfg.CMDBCAFile != good {
		t.Fatalf("CMDBCAFile = %q, want %q", cfg.CMDBCAFile, good)
	}
	if _, err := Load(envFunc(map[string]string{key: good})); err == nil || !strings.Contains(err.Error(), key) {
		t.Errorf("a CMDB CA bundle without a provider must be refused, got %v", err)
	}
}
