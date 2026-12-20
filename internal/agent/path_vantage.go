// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/canary"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/testspec"
)

// Agent path vantages (blind test G1). With path.enabled the agent traces the
// route from its own network to each of its tests' targets and reports it, so
// the path view shows the route the agent's probes take rather than only the
// control plane's. It reuses the control plane's tracer and the same SSRF
// guard as the test's canary: a private target needs the test's audited
// allow_private_targets exception, and loopback or metadata addresses never
// trace.

// PathConfig turns agent-side path tracing on.
type PathConfig struct {
	Enabled bool `yaml:"enabled"`
	// Interval between rounds per test. Default 5m; at least 1m.
	Interval Duration `yaml:"interval"`
	// Unprivileged uses datagram ICMP only. Without CAP_NET_RAW (Linux) or
	// root (macOS) a trace sees only the destination, not the hops.
	Unprivileged bool `yaml:"unprivileged"`
}

const (
	defaultPathInterval = 5 * time.Minute
	minPathInterval     = time.Minute
	pathReportQueue     = 32
	pathReportsPerTick  = 8
)

func (c PathConfig) interval() time.Duration {
	if c.Interval.Std() <= 0 {
		return defaultPathInterval
	}
	return c.Interval.Std()
}

func (c PathConfig) validate() error {
	if c.Enabled && c.Interval.Std() != 0 && c.Interval.Std() < minPathInterval {
		return fmt.Errorf("path.interval must be at least %s", minPathInterval)
	}
	return nil
}

type pathReport struct {
	testID  string
	payload []byte
}

type pathTarget struct {
	testID string
	target string
	params map[string]string
}

// pathTargets is every test this agent runs that names a target.
func (h *Host) pathTargets() []pathTarget {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []pathTarget
	add := func(s scheduled) {
		if s.testID != "" && s.target != "" {
			out = append(out, pathTarget{testID: s.testID, target: s.target, params: s.params})
		}
	}
	for _, s := range h.scheduled {
		add(s)
	}
	for _, ct := range h.central {
		add(ct.sched)
	}
	return out
}

// runPath is the tracer; a seam for tests.
var runPath = path.Run

// resolveIPv4 is DNS resolution; a seam for tests.
var resolveIPv4 = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
}

// tracePathTo traces one test's target under its own SSRF guard and returns
// the report to send.
func (a *Agent) tracePathTo(ctx context.Context, t pathTarget) (pathReport, error) {
	host := path.TargetHost(t.target)
	guard := canary.GuardFromParams(t.params)
	if err := guard.CheckHost(host); err != nil {
		return pathReport{}, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		addrs, rerr := resolveIPv4(ctx, host)
		if rerr != nil || len(addrs) == 0 {
			return pathReport{}, fmt.Errorf("resolve %s: %w", host, errors.Join(rerr, errors.New("no IPv4 address")))
		}
		ip = addrs[0]
	}
	if err := guard.CheckIP(ip); err != nil {
		return pathReport{}, err
	}
	// The test was validated when it was saved; a value this build cannot read
	// leaves the probes unmarked rather than failing the trace.
	dscp, _ := testspec.PathDSCP(t.params)
	p, err := runPath(ctx, path.Config{Target: ip.Unmap().String(), Mode: "icmp", MaxHops: 30, TraceCount: 3,
		ProbesPerHop: 3, PerHopTimeout: 2 * time.Second, Privileged: !a.cfg.Path.Unprivileged,
		DSCP: dscp, ProbeMTU: true})
	if err != nil {
		return pathReport{}, err
	}
	// The control plane keys history by the test's host and stamps this
	// agent's vantage from its certificate.
	p.Target = host
	p.Vantage = ""
	b, err := json.Marshal(p)
	if err != nil {
		return pathReport{}, err
	}
	return pathReport{testID: t.testID, payload: b}, nil
}

// runPathVantage traces every test once per interval and queues the reports
// for the next control-plane session tick.
func (a *Agent) runPathVantage(ctx context.Context) {
	interval := a.cfg.Path.interval()
	timer := time.NewTimer(firstProbeJitter)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		for _, t := range a.host.pathTargets() {
			if ctx.Err() != nil {
				return
			}
			report, err := a.tracePathTo(ctx, t)
			if err != nil {
				a.log.Warn("path trace skipped", "test", t.testID, "error", err.Error())
				continue
			}
			a.pathOut.put(report)
		}
		timer.Reset(interval)
	}
}

// pathQueue holds the newest unsent round per test: a round traced while the
// control plane was away replaces the older one instead of queueing behind it.
type pathQueue struct {
	mu      sync.Mutex
	pending map[string]pathReport
}

func (q *pathQueue) put(r pathReport) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.pending == nil {
		q.pending = map[string]pathReport{}
	}
	if _, ok := q.pending[r.testID]; !ok && len(q.pending) >= pathReportQueue {
		return // bounded: a new test waits for the next round
	}
	q.pending[r.testID] = r
}

func (q *pathQueue) take(n int) []pathReport {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]pathReport, 0, n)
	for id, r := range q.pending {
		if len(out) == n {
			break
		}
		out = append(out, r)
		delete(q.pending, id)
	}
	return out
}

// sendPathReports sends queued path rounds on the current session.
func (a *Agent) sendPathReports(ctx context.Context, client *Client) {
	for _, r := range a.pathOut.take(pathReportsPerTick) {
		if err := client.ReportPath(ctx, &agentv1.ReportPathRequest{TestId: r.testID, PathJson: r.payload}); err != nil {
			a.log.Warn("path report refused", "test", r.testID, "error", err.Error())
		}
	}
}
