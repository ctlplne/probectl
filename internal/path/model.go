// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package path

import (
	"fmt"
	"time"
)

// MPLSLabel is one entry of an MPLS label stack carried on an ICMP Time Exceeded
// response (RFC 4950).
type MPLSLabel struct {
	Label uint32 `json:"label"`
	TC    uint8  `json:"tc"`
	S     bool   `json:"s"` // bottom-of-stack
	TTL   uint8  `json:"ttl"`
}

// HopNode is one distinct responder observed at a TTL position. Two or more nodes
// at the same TTL are ECMP branches.
type HopNode struct {
	IP        string      `json:"ip"`
	Sent      int         `json:"sent"`
	Received  int         `json:"received"`
	LossRatio float64     `json:"loss_ratio"`
	RTTMinMs  float64     `json:"rtt_min_ms"`
	RTTAvgMs  float64     `json:"rtt_avg_ms"`
	RTTMaxMs  float64     `json:"rtt_max_ms"`
	MPLS      []MPLSLabel `json:"mpls,omitempty"`
	// QuotedTTL is the original IPv4 TTL returned by a matched hop-limit
	// response. Zero means absent, zero on the wire, or conflicting replies.
	QuotedTTL uint8 `json:"quoted_ttl,omitempty"`
	// QuotedTOS is the TOS byte (DSCP in its top six bits) of the probe as
	// this router received it, from the IPv4 header its Time Exceeded quotes:
	// a value that differs from the probe's own DSCP means the network
	// re-marked it on the way. Absent without a quote, or when this
	// responder's replies disagreed.
	QuotedTOS *uint8 `json:"quoted_tos,omitempty"`
	// QuotedSource is the probe's source address as this router received it,
	// from the same quote: a value that differs from what earlier hops
	// received means a NAT translated it in between. Absent like QuotedTOS.
	QuotedSource string `json:"quoted_source,omitempty"`
	// ForwardingLossRatio is the share of this responder's probes lost at or
	// before it AND still lost at every hop after it on the same flows: loss
	// that carries on toward the destination. A router that only rate-limits
	// its own replies shows response loss (LossRatio) but no forwarding loss.
	// Absent on rounds stored before it was computed.
	ForwardingLossRatio *float64 `json:"forwarding_loss_ratio,omitempty"`
	// Network and Hostname name a public responder: who holds its address,
	// from the deployment's open-data sources, and its reverse-DNS name when
	// the deployment turned reverse lookups on (PROBECTL_PATH_RDNS). Both are
	// attached when a path is served and never stored with the round.
	Network  *HopNetwork `json:"network,omitempty"`
	Hostname string      `json:"hostname,omitempty"`
	// Geo is present only when the deployment enriched the responder from an
	// operator-supplied location table (see geo.go). Never fetched externally.
	Geo *HopGeo `json:"geo,omitempty"`
}

// HopGeo is an approximate location for a responder, sourced exclusively from
// operator-supplied data — the product never phones a geolocation service.
type HopGeo struct {
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	City    string  `json:"city,omitempty"`
	Country string  `json:"country,omitempty"`
	Source  string  `json:"source,omitempty"`
}

// HopNetwork is who holds a responder's public address, as the deployment's
// open-data sources describe it (an ASN file or Team Cymru, PeeringDB, RIR
// statistics). Sources names the datasets that contributed, so the answer can
// be traced to them.
type HopNetwork struct {
	ASN     uint32   `json:"asn,omitempty"`
	Name    string   `json:"name,omitempty"`
	Prefix  string   `json:"prefix,omitempty"`
	Country string   `json:"country,omitempty"`
	IXP     string   `json:"ixp,omitempty"`
	Sources []string `json:"sources,omitempty"`
}

// Hop is everything observed at one TTL distance from the source.
type Hop struct {
	TTL   int       `json:"ttl"`
	Nodes []HopNode `json:"nodes"`
}

// Link is an observed adjacency: a responder at TTL was followed by To at TTL+1
// within the same (stable) flow.
type Link struct {
	TTL  int    `json:"ttl"`
	From string `json:"from"`
	To   string `json:"to"`
}

// MeasurementFidelity is a closed, versioned receipt describing how a path's
// latency and hop evidence was acquired. It prevents precise-looking RTTs from
// implying kernel or NIC timestamping that the current engine does not use.
// Zero-value/absent receipts are legacy snapshots and must stay unknown rather
// than being reconstructed from mode alone.
type MeasurementFidelity struct {
	Version              int    `json:"version"`
	ProbeTransport       string `json:"probe_transport"`       // icmp | tcp | mixed
	AcquisitionMode      string `json:"acquisition_mode"`      // raw_icmp | icmp_datagram | tcp_connect_raw_icmp | tcp_connect | mixed
	TimingSource         string `json:"timing_source"`         // application_monotonic
	HopVisibility        string `json:"hop_visibility"`        // full | destination_only | mixed
	KernelTimestamping   bool   `json:"kernel_timestamping"`   // true only when actually enabled
	HardwareTimestamping bool   `json:"hardware_timestamping"` // true only when actually enabled
}

// VantageControlPlane is the vantage of a path the control plane traced from
// its own host. A path traced from the control plane shows the route from
// where the control plane runs, which can differ from the route an agent's
// probes take; agents with path tracing on report their own rounds under
// AgentVantage (see vantage.go).
const VantageControlPlane = "control_plane"

// Path is the merged, multi-path result of a discovery.
type Path struct {
	Target              string               `json:"target"`
	TargetIP            string               `json:"target_ip"`
	Mode                string               `json:"mode"`
	MaxHops             int                  `json:"max_hops"`
	TraceCount          int                  `json:"trace_count"`
	DestinationReached  bool                 `json:"destination_reached"`
	MeasurementFidelity *MeasurementFidelity `json:"measurement_fidelity,omitempty"`
	// Vantage is where the trace ran from (VantageControlPlane). The API sets
	// it on every path it serves; see internal/control.stampPathVantage.
	Vantage string `json:"vantage,omitempty"`
	Hops    []Hop  `json:"hops"`
	Links   []Link `json:"links"`
	// InferredMPLS contains hypotheses supported by quoted TTLs. Observed
	// labels remain on the hop nodes independently of these hypotheses.
	InferredMPLS []MPLSInference `json:"inferred_mpls,omitempty"`
	// ProbeDSCP is the DSCP the probes left with, on a trace whose routers'
	// quotes are visible (raw ICMP), so each hop's QuotedTOS can be read
	// against it.
	ProbeDSCP *uint8 `json:"probe_dscp,omitempty"`
	// MTU is what one path-MTU probe learned, where the agent could run one.
	MTU *MTUResult `json:"mtu,omitempty"`
}

// MTUResult is what a path-MTU probe learned: echo requests with Don't
// Fragment set, from 1500 bytes down to each next-hop MTU a router reports
// with "fragmentation needed".
type MTUResult struct {
	// Bytes is the largest probe the target answered; 0 when none did.
	Bytes int `json:"bytes"`
	// Reached says the target answered a probe of that size.
	Reached bool `json:"reached"`
	// Drops are the routers that refused a probe as too big for their next
	// link, in the order the probe met them.
	Drops []MTUDrop `json:"drops,omitempty"`
	// LinkMTU is the vantage's own link MTU when it is below 1500 bytes: the
	// probes started there, so the path may carry no more than that.
	LinkMTU int `json:"link_mtu,omitempty"`
}

// MTUDrop is one router's "fragmentation needed" answer: the next link's MTU,
// or 0 when the router did not name it.
type MTUDrop struct {
	IP  string `json:"ip"`
	MTU int    `json:"mtu"`
}

// Config is a path-test definition.
type Config struct {
	Target        string
	Mode          string // "icmp" | "tcp"
	Port          int    // TCP mode target port
	TraceCount    int    // number of distinct flows (3–10)
	MaxHops       int    // TTL ceiling
	ProbesPerHop  int    // probes per (flow, TTL)
	PerHopTimeout time.Duration
	Privileged    bool // prefer raw sockets (full traceroute)
	// DSCP marks every probe (0-63, the top six bits of the IPv4 TOS byte),
	// so each hop's quote shows whether the network kept the marking.
	DSCP uint8
	// ProbeMTU runs one path-MTU probe after the traces (raw ICMP on Linux).
	ProbeMTU bool
	// GapLimit ends a raw trace after this many unanswered TTLs in a row past
	// the last hop that answered (default 8): beyond such a gap nothing
	// further is likely to answer, and the destination may never reply.
	GapLimit int
	// RoundGap is the least time between two probe rounds of one discovery
	// (default 1s). Routers answer TTL-expired probes from one host only
	// about once a second after a short burst (Linux: 6, then 1 a second),
	// so a discovery that sends its rounds a gap apart keeps every hop
	// answering, for itself and for the next discovery through the same
	// routers.
	RoundGap time.Duration
}

// normalize fills defaults and validates the config.
func (c *Config) normalize() error {
	if c.Target == "" {
		return fmt.Errorf("path: target is required")
	}
	switch c.Mode {
	case "":
		c.Mode = "icmp"
	case "icmp", "tcp":
	default:
		return fmt.Errorf("path: unknown mode %q (want icmp|tcp)", c.Mode)
	}
	if c.Mode == "tcp" && (c.Port < 1 || c.Port > 65535) {
		return fmt.Errorf("path: tcp mode requires a valid port")
	}
	if c.TraceCount == 0 {
		c.TraceCount = 3
	}
	if c.TraceCount < 1 || c.TraceCount > 16 {
		return fmt.Errorf("path: trace_count must be between 1 and 16")
	}
	if c.MaxHops == 0 {
		c.MaxHops = 30
	}
	if c.MaxHops < 1 || c.MaxHops > 64 {
		return fmt.Errorf("path: max_hops must be between 1 and 64")
	}
	if c.ProbesPerHop == 0 {
		c.ProbesPerHop = 1
	}
	if c.ProbesPerHop < 1 || c.ProbesPerHop > 10 {
		return fmt.Errorf("path: probes_per_hop must be between 1 and 10")
	}
	if c.PerHopTimeout == 0 {
		c.PerHopTimeout = time.Second
	}
	if c.RoundGap == 0 {
		c.RoundGap = time.Second
	}
	if c.RoundGap < 0 || c.RoundGap > 10*time.Second {
		return fmt.Errorf("path: round_gap must be between 0 and 10s")
	}
	if c.DSCP > 63 {
		return fmt.Errorf("path: dscp must be between 0 and 63")
	}
	if c.GapLimit == 0 {
		c.GapLimit = 8
	}
	if c.GapLimit < 1 || c.GapLimit > 64 {
		return fmt.Errorf("path: gap_limit must be between 1 and 64")
	}
	return nil
}

// hopObservation is what one flow saw at one TTL. Because a flow follows a single
// stable path, all of that flow's probes at a TTL reach the same responder, so
// loss is attributable to that responder.
type hopObservation struct {
	ttl       int
	ip        string // responder; "" when no probe got a response
	sent      int
	received  int
	rtts      []time.Duration
	mpls      []MPLSLabel
	quotedTTL uint8
	// quotedTOS and quotedSrc are what this flow's replies at this TTL quoted
	// of the probe; tosOK is false when none quoted it or they disagreed.
	quotedTOS uint8
	tosOK     bool
	quotedSrc string
	final     bool // the destination responded (echo reply / TCP SYN-ACK or RST)
}

// flowTrace is one single-flow traceroute: observations by ascending TTL, ending
// at the destination or MaxHops.
type flowTrace struct {
	flowID   uint16
	hops     []hopObservation
	fidelity MeasurementFidelity
}
