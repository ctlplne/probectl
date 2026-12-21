// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package l7redact

import (
	"math"
	"strings"

	"github.com/ctlplne/probectl/internal/crypto"
)

// D-65: a DNS question name is minimized before it leaves the host that saw
// it (the eBPF agent, or the resolver host running `probectl dnstap listen`),
// so the DNS detectors cannot read the raw name downstream. They keep their
// signal from features computed where the raw name exists, in memory only:
// the first label's entropy and length, the name's length, and keyed tokens
// that let a detector count DISTINCT names and subdomains without learning
// any of them. The key is random per process and never leaves it.

// DNSTokenBytes is a token's length: enough to count distinct names in a
// detector window, too short to carry content.
const DNSTokenBytes = 8

// DNSFeatures are the DNS detectors' inputs for one raw question name.
type DNSFeatures struct {
	FirstLabelEntropy float64
	FirstLabelLength  int
	QNameBytes        int
	// NameToken and SubdomainToken are keyed; empty without a key, and
	// SubdomainToken is empty for a name with no labels left of its
	// registered domain.
	NameToken      []byte
	SubdomainToken []byte
}

// NewDNSKey mints a per-process token key. A failure returns nil, which
// leaves tokens off (the detectors then fall back to the minimized name).
func NewDNSKey() []byte {
	k, err := crypto.Random(32)
	if err != nil {
		return nil
	}
	return k
}

// ComputeDNSFeatures computes the detector features of one raw question
// name. ok is false for an empty name.
func ComputeDNSFeatures(raw string, key []byte) (f DNSFeatures, ok bool) {
	name := strings.TrimSuffix(raw, ".")
	if name == "" {
		return DNSFeatures{}, false
	}
	first := name
	if i := strings.IndexByte(name, '.'); i > 0 {
		first = name[:i]
	}
	f = DNSFeatures{FirstLabelEntropy: ShannonEntropy(first), FirstLabelLength: len(first), QNameBytes: len(raw)}
	if len(key) == 0 {
		return f, true
	}
	f.NameToken = dnsToken(key, "n:"+strings.ToLower(name))
	if domain := RegisteredDomain(name); domain != "" && len(domain) < len(name) {
		f.SubdomainToken = dnsToken(key, "s:"+strings.ToLower(name[:len(name)-len(domain)-1]))
	}
	return f, true
}

func dnsToken(key []byte, v string) []byte {
	return crypto.Default.Sign(key, []byte(v))[:DNSTokenBytes]
}

// ShannonEntropy is the per-byte Shannon entropy (bits) of s: the measure the
// control plane's DGA detector applies.
func ShannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}
