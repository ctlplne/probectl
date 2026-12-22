// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"reflect"
	"strings"
	"testing"
)

// The console learns what a collector can scan with by name alone.
func TestCredentialNamesCarryNoSecret(t *testing.T) {
	got := CredentialNames([]string{
		"PATH=/bin",
		"PROBECTL_DEVICE_CRED_CORE_RO_COMMUNITY=made-up-community",
		"PROBECTL_DEVICE_CRED_CORE_RO_USERNAME=reader",
		"PROBECTL_DEVICE_CRED_CORE_RO_AUTH_PASS=made-up-pass",
		"PROBECTL_DEVICE_CRED_STREAM_USERNAME=reader",
		"PROBECTL_DEVICE_CRED_STREAM_PASSWORD=vault:kv/gnmi#password",
		"PROBECTL_DEVICE_CRED_EMPTY_COMMUNITY=",
		"PROBECTL_DEVICE_CRED_HALF_USERNAME=reader",
		"PROBECTL_DEVICE_CRED_COMMUNITY=no-name",
		"PROBECTL_DEVICE_CRED_ODD_SOMETHING=else",
	})
	want := []NamedCredential{
		{Name: "core_ro", Transports: []string{TransportSNMPv2c, TransportSNMPv3}},
		{Name: "half", Transports: []string{}},
		{Name: "stream", Transports: []string{TransportGNMI}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for _, one := range got {
		if strings.Contains(one.Name, "made") || strings.Contains(one.Name, "vault") {
			t.Fatalf("a name carries a value: %+v", one)
		}
	}
	// The name that is offered resolves to the same credential.
	env := map[string]string{"PROBECTL_DEVICE_CRED_CORE_RO_COMMUNITY": "made-up-community"}
	if c, err := NewEnvCredentials(func(k string) string { return env[k] }).Resolve(got[0].Name); err != nil || c.Community != "made-up-community" {
		t.Fatalf("the offered name does not resolve: %v", err)
	}
}
