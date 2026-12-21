// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"context"
	"time"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/threat/dnstap"
)

// SubmitResolverDNSLookups sends one minute of a bound resolver's client
// lookups for the DNS detectors (FX-48, F37). Each lookup was reduced on this
// host: only the registered domain, the client address and the raw name's
// keyed features are on the wire. The server takes tenant and resolver from
// the certificate and the operator's assignment, never from this request.
func (c *EvidenceClient) SubmitResolverDNSLookups(ctx context.Context, source string, minute dnstap.LookupMinute) (*agentv1.ResolverDNSLookupsReceipt, error) {
	if c == nil || !dnstap.ValidSourceRef(source) || minute.From.IsZero() || !minute.From.Equal(minute.From.Truncate(time.Minute)) ||
		len(minute.Lookups) > dnstap.MaxLookupsPerMinute || len(minute.Lookups)+int(minute.Dropped) == 0 {
		return nil, ErrEvidenceBatchInvalid
	}
	data := &agentv1.ResolverDNSLookups{ConfiguredRef: source, FromUnixNanos: minute.From.UnixNano(), Dropped: minute.Dropped}
	for _, l := range minute.Lookups {
		data.Lookups = append(data.Lookups, &agentv1.ResolverDNSLookup{
			ClientAddress: l.Client.AsSlice(), Name: l.Domain, ObservedUnixNanos: l.At.UnixNano(),
			FirstLabelEntropy: l.Features.FirstLabelEntropy, FirstLabelLength: uint32(l.Features.FirstLabelLength),
			QnameBytes: uint32(l.Features.QNameBytes), NameToken: l.Features.NameToken, SubdomainToken: l.Features.SubdomainToken,
		})
	}
	request := &agentv1.SubmitEntityEvidenceRequest{ResolverDnsLookups: data}
	if proto.Size(request) > dnstap.MaxLookupsWireBytes {
		return nil, ErrEvidenceBatchInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, evidenceDeliveryTimeout)
	defer cancel()
	response, err := c.submitExclusiveEvidence(ctx, request)
	if err != nil {
		return nil, err
	}
	receipt := response.GetResolverDnsLookups()
	if !exclusiveEvidenceReceipt(response, "resolver_dns_lookups") || receipt == nil ||
		receipt.GetLookups() != uint32(len(minute.Lookups)) || len(receipt.ProtoReflect().GetUnknown()) != 0 {
		return nil, ErrEvidenceBatchInvalid
	}
	return receipt, nil
}
