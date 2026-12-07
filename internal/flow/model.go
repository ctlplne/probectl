// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flow

import (
	"math"
	"net/netip"
	"strconv"
	"time"

	flowv1 "github.com/ctlplne/probectl/internal/gen/probectl/flow/v1"
)

// Wire protocols a Record can be decoded from (FlowRecord.flow_protocol).
const (
	ProtoNetFlow5          = "netflow5"
	ProtoNetFlow9          = "netflow9"
	ProtoIPFIX             = "ipfix"
	ProtoSFlow5            = "sflow5"
	ProtoAWSVPCFlowLogs    = "aws_vpc_flow_logs"
	ProtoAzureNSGFlowLogs  = "azure_nsg_flow_logs"
	ProtoAzureVNetFlowLogs = "azure_vnet_flow_logs"
	ProtoGCPVPCFlowLogs    = "gcp_vpc_flow_logs"
)

// Record is one normalized flow observation, decoded from any of the four wire
// protocols. Addresses use netip so v4/v6 handling stays allocation-free in the
// hot path; ToProto maps onto the OTel-named flowv1.FlowRecord.
type Record struct {
	TenantID string
	AgentID  string

	// Exporter is the device that emitted the datagram (the UDP source);
	// ObservationDomain is the v9 source ID / IPFIX observation domain /
	// sFlow sub-agent ID — together they scope template state.
	Exporter          string
	ObservationDomain uint32
	Protocol          string

	ObservedAt time.Time // collector receive time
	Start, End time.Time // flow start/end (exporter clock mapped to unix)
	// Keep field provenance through the legacy export-time fallback.
	exporterStart, exporterEnd bool

	SrcAddr, DstAddr netip.Addr
	SrcPort, DstPort uint16
	Transport        uint8 // IP protocol number (6 tcp, 17 udp, 1 icmp, ...)

	InIf, OutIf uint32
	VLAN        uint16
	ToS         uint8
	TCPFlags    uint8
	NextHop     netip.Addr

	Bytes, Packets uint64
	SamplingRate   uint64 // 1 = unsampled
	// Set while folding multiple exporter information elements; the record is
	// refused before it can reach the bus or a routing witness.
	counterOverflow bool

	// Device-asserted AS numbers (NetFlow v5/v9/IPFIX can export these); the
	// control-plane enricher (S15) fills them only when zero.
	SrcAS, DstAS uint32
}

// transportName maps an IP protocol number onto the OTel network.transport
// values where one exists; other protocols carry their number as a string
// (no invented names — CONTRIBUTING.md telemetry conventions).
func transportName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1, 58:
		return "icmp"
	default:
		return strconv.FormatUint(uint64(p), 10)
	}
}

// networkType returns the OTel network.type value for the record's addresses.
func networkType(a netip.Addr) string {
	switch {
	case !a.IsValid():
		return ""
	case a.Is4() || a.Is4In6():
		return "ipv4"
	default:
		return "ipv6"
	}
}

// rate returns the effective sampling rate (1 = unsampled) so scaling never
// multiplies by zero.
func (r Record) rate() uint64 {
	if r.SamplingRate == 0 {
		return 1
	}
	return r.SamplingRate
}

// countersFit rejects unrepresentable exporter sums and sampling correction.
// A wrapped value could make a high-volume observation look arbitrarily small.
func (r Record) countersFit() bool {
	rate := r.rate()
	return !r.counterOverflow && r.Bytes <= math.MaxUint64/rate && r.Packets <= math.MaxUint64/rate
}

// ToProto maps the record onto the bus/storage schema, applying sampling
// correction (bytes_scaled / packets_scaled = raw x rate). Callers must first
// pass countersFit; the wire decoder and bus emitter enforce that admission.
func (r Record) ToProto() *flowv1.FlowRecord {
	pr := &flowv1.FlowRecord{
		TenantId:           r.TenantID,
		AgentId:            r.AgentID,
		ExporterAddress:    r.Exporter,
		ObservationDomain:  r.ObservationDomain,
		FlowProtocol:       r.Protocol,
		ObservedAtUnixNano: unixNano(r.ObservedAt),
		StartUnixNano:      unixNano(r.Start),
		EndUnixNano:        unixNano(r.End),
		ClockBasis:         r.clockBasis(),
		SourcePort:         uint32(r.SrcPort),
		DestinationPort:    uint32(r.DstPort),
		NetworkTransport:   transportName(r.Transport),
		NetworkType:        networkType(r.SrcAddr),
		InputInterface:     r.InIf,
		OutputInterface:    r.OutIf,
		Vlan:               uint32(r.VLAN),
		Tos:                uint32(r.ToS),
		TcpFlags:           uint32(r.TCPFlags),
		Bytes:              r.Bytes,
		Packets:            r.Packets,
		SamplingRate:       r.rate(),
		BytesScaled:        r.Bytes * r.rate(),
		PacketsScaled:      r.Packets * r.rate(),
		SourceAsn:          r.SrcAS,
		DestinationAsn:     r.DstAS,
	}
	if r.SrcAddr.IsValid() {
		pr.SourceAddress = r.SrcAddr.Unmap().String()
	}
	if r.DstAddr.IsValid() {
		pr.DestinationAddress = r.DstAddr.Unmap().String()
	}
	if r.NextHop.IsValid() && !r.NextHop.IsUnspecified() {
		pr.NextHop = r.NextHop.Unmap().String()
	}
	return pr
}

func (r Record) clockBasis() flowv1.FlowClockBasis {
	if !validFlowClock(r.Start) || !validFlowClock(r.End) || r.Start.After(r.End) {
		return flowv1.FlowClockBasis_FLOW_CLOCK_BASIS_UNSPECIFIED
	}
	if r.exporterStart && r.exporterEnd {
		return flowv1.FlowClockBasis_FLOW_CLOCK_BASIS_EXPORTER_INTERVAL
	}
	if r.Protocol == ProtoSFlow5 && r.Start.Equal(r.ObservedAt) && r.End.Equal(r.ObservedAt) {
		return flowv1.FlowClockBasis_FLOW_CLOCK_BASIS_COLLECTOR_SAMPLE
	}
	return flowv1.FlowClockBasis_FLOW_CLOCK_BASIS_UNSPECIFIED
}

func validFlowClock(at time.Time) bool {
	if at.IsZero() {
		return false
	}
	nanos := at.UnixNano()
	return nanos > 0 && time.Unix(0, nanos).Equal(at)
}

func unixNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}
