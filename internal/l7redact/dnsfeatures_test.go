// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package l7redact

import (
	"bytes"
	"math"
	"testing"
)

// D-65: the features of a raw name are computed where it exists. The tokens
// tell names and subdomains apart under one key without carrying them, and
// a name with nothing left of its registered domain has no subdomain token.
func TestComputeDNSFeaturesKeepsTheSignalNotTheName(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	f, ok := ComputeDNSFeatures("Qx7k2Lm9Wp.rendezvous.example.com.", key)
	if !ok || f.FirstLabelLength != 10 || f.QNameBytes != len("Qx7k2Lm9Wp.rendezvous.example.com.") ||
		math.Abs(f.FirstLabelEntropy-ShannonEntropy("Qx7k2Lm9Wp")) > 1e-12 || f.FirstLabelEntropy < 3.3 {
		t.Fatalf("features = %+v, ok %v", f, ok)
	}
	if len(f.NameToken) != DNSTokenBytes || len(f.SubdomainToken) != DNSTokenBytes {
		t.Fatalf("tokens are not %d bytes: %+v", DNSTokenBytes, f)
	}
	again, _ := ComputeDNSFeatures("qx7k2lm9wp.RENDEZVOUS.example.com", key)
	if !bytes.Equal(again.NameToken, f.NameToken) || !bytes.Equal(again.SubdomainToken, f.SubdomainToken) {
		t.Fatal("one name under one key gave two tokens (case or the trailing dot changed it)")
	}
	other, _ := ComputeDNSFeatures("Qx7k2Lm9Wp.rendezvous.example.com.", bytes.Repeat([]byte{8}, 32))
	if bytes.Equal(other.NameToken, f.NameToken) {
		t.Fatal("two keys gave one token: the token does not depend on the process key")
	}
	sibling, _ := ComputeDNSFeatures("Zz1.rendezvous.example.com", key)
	if bytes.Equal(sibling.NameToken, f.NameToken) || bytes.Equal(sibling.SubdomainToken, f.SubdomainToken) {
		t.Fatal("two names shared a token")
	}
	bare, _ := ComputeDNSFeatures("example.com", key)
	if len(bare.SubdomainToken) != 0 || len(bare.NameToken) != DNSTokenBytes {
		t.Fatalf("a registered domain alone = %+v", bare)
	}
	keyless, ok := ComputeDNSFeatures("a.example.com", nil)
	if !ok || keyless.NameToken != nil || keyless.SubdomainToken != nil || keyless.FirstLabelLength != 1 {
		t.Fatalf("without a key = %+v", keyless)
	}
	if _, ok := ComputeDNSFeatures(".", key); ok {
		t.Fatal("the root name has no features")
	}
	if len(NewDNSKey()) != 32 || bytes.Equal(NewDNSKey(), NewDNSKey()) {
		t.Fatal("process keys are not random 32-byte keys")
	}
}

func TestShannonEntropy(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want float64
	}{{"", 0}, {"aaaa", 0}, {"ab", 1}, {"abcd", 2}, {"0123456789abcdef", 4}} {
		if got := ShannonEntropy(tc.in); math.Abs(got-tc.want) > 1e-12 {
			t.Errorf("ShannonEntropy(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
