// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	ebpfv1 "github.com/ctlplne/probectl/internal/gen/probectl/ebpf/v1"
	"github.com/ctlplne/probectl/internal/l7redact"
)

// D-65: the agent minimizes a DNS question name before it leaves, and keeps
// the detectors' signal in features computed from the raw name in memory
// (l7redact.ComputeDNSFeatures, shared with the resolver dnstap listener).

// newDNSKey mints the per-process token key. A failure leaves tokens off (the
// detectors then fall back to the stored, minimized name).
func newDNSKey() []byte { return l7redact.NewDNSKey() }

// dnsFeatures computes the detector features of one raw question name.
func dnsFeatures(raw string, key []byte) *ebpfv1.DNSFeatures {
	f, ok := l7redact.ComputeDNSFeatures(raw, key)
	if !ok {
		return nil
	}
	return &ebpfv1.DNSFeatures{
		FirstLabelEntropy: f.FirstLabelEntropy, FirstLabelLength: uint32(f.FirstLabelLength),
		QnameBytes: uint32(f.QNameBytes), NameToken: f.NameToken, SubdomainToken: f.SubdomainToken,
	}
}

// dnsOptions is the deployment's DNS-name rule as this agent knows it: the
// registered domain only unless the control plane said otherwise (a missing or
// unreachable channel applies the strictest rule).
func (a *Agent) dnsOptions() l7redact.Options {
	only := true
	if a.policy != nil {
		only = a.policy.DNSRegisteredDomainOnly()
	}
	return l7redact.Options{DNSRegisteredDomainOnly: only}
}
