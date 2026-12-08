// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package path is probectl's ECMP/MPLS-aware path-discovery engine (S10).
//
// The API runs Paris-style ICMP traceroutes: a forced checksum holds each
// trace's flow identifier across TTLs, while distinct identifiers can explore
// different ECMP branches. The package also has a TCP tracer that reuses one
// kernel-selected source port across TTLs; its flowID does not select a port,
// and the API does not expose TCP mode. It detects MPLS label stacks (RFC 4884/4950)
// on Time Exceeded responses, and merges the per-flow traces into one multi-path
// Path — hops with per-node RTT/loss and MPLS, plus the links between them — for
// the path visualization (S11) and ClickHouse storage.
package path
