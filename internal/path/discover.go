// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package path

import "context"

// tracer runs single-flow traceroutes. The real ICMP/TCP engine implements it;
// tests use a fake. It is unexported so the public surface is just Run + the
// path model.
type tracer interface {
	resolve(target string) (string, error)
	traceFlow(ctx context.Context, cfg Config, targetIP string, flowID uint16) (flowTrace, error)
}

// discover runs cfg.TraceCount traces with distinct flow identifiers and merges
// them into one multi-path Path. ICMP uses those identifiers as fixed checksums
// to explore ECMP branches; TCP holds its tuple per trace but ignores flowID.
func discover(ctx context.Context, tr tracer, cfg Config) (*Path, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	targetIP, err := tr.resolve(cfg.Target)
	if err != nil {
		return nil, err
	}
	traces := make([]flowTrace, 0, cfg.TraceCount)
	for i := 0; i < cfg.TraceCount; i++ {
		ft, err := tr.traceFlow(ctx, cfg, targetIP, flowIDFor(i))
		if err != nil {
			return nil, err
		}
		traces = append(traces, ft)
	}
	p := mergeTraces(cfg, targetIP, traces)
	// Only a target that answered the traces' small probes can say anything
	// by leaving a large one unanswered.
	if prober, ok := tr.(mtuProber); ok && cfg.ProbeMTU && p.DestinationReached {
		p.MTU = prober.probeMTU(ctx, cfg, targetIP)
	}
	return p, nil
}

// mtuProber is a tracer that can also find the path MTU toward the target.
type mtuProber interface {
	probeMTU(ctx context.Context, cfg Config, targetIP string) *MTUResult
}

// flowIDFor returns a distinct, non-zero flow identifier for the i-th trace.
func flowIDFor(i int) uint16 {
	return uint16(0xa001 + i*0x0111)
}
