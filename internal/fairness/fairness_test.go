// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package fairness

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// fakeClock is a deterministic, manually-advanced clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_700_000_000, 0)} }
func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// memSource is a PolicySource for tests.
type memSource struct {
	mu       sync.Mutex
	policies map[string]Policy
	fail     bool
	fetches  int
}

func (m *memSource) PolicyFor(_ context.Context, tenantID string) (Policy, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fetches++
	if m.fail {
		return Policy{}, false, errors.New("policy store down")
	}
	p, ok := m.policies[tenantID]
	return p, ok, nil
}

// eventually polls until fn() is true (the async policy refresh).
func eventually(t *testing.T, fn func() bool) {
	t.Helper()
	// Bounded synchronization with the off-hot-path policy refresh. DPR-482
	// reproduces invalidation racing a stale in-flight fetch deterministically;
	// extending this polling deadline cannot repair that cache race.
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

// TestBackpressureIsolation is the named backpressure test: tenant A's burst
// is shed at A's own bound while tenant B's traffic — arriving in the same
// instants through the same gate — is admitted in full. One tenant's burst
// is never another tenant's problem.
func TestBackpressureIsolation(t *testing.T) {
	clk := newFakeClock()
	// A is bounded to 100 results/sec with a 1-second burst (capacity 100);
	// B is unbounded (no policy, no deployment default).
	src := &memSource{policies: map[string]Policy{
		"tnA": {ResultsPerSec: 100, BurstSeconds: 1},
	}}
	g := NewGate(Policy{}, src).WithNow(clk.now)
	ctx := context.Background()
	g.EffectivePolicy(ctx, "tnA") // trigger the async fetch
	eventually(t, func() bool { return g.EffectivePolicy(ctx, "tnA").ResultsPerSec == 100 })

	// A bursts 1000 messages in one instant; B sends 50 interleaved.
	var aAdmit, aShed, bAdmit int
	for i := range 1000 {
		if g.AdmitN(ctx, "tnA", MeterResults, 1) {
			aAdmit++
		} else {
			aShed++
		}
		if i%20 == 0 {
			if g.AdmitN(ctx, "tnB", MeterResults, 1) {
				bAdmit++
			}
		}
	}
	if bAdmit != 50 {
		t.Fatalf("tenant B must be untouched by A's burst: admitted %d/50", bAdmit)
	}
	// A's admission is bounded by its burst capacity (deficit semantics allow
	// at most one extra call past zero).
	if aAdmit > 101 || aAdmit < 100 {
		t.Fatalf("tenant A's burst must be capped at its capacity: admitted %d", aAdmit)
	}
	if aShed != 1000-aAdmit {
		t.Fatalf("shed accounting: %d", aShed)
	}
	// Recovery, not punishment: a second later A has ~100 more tokens.
	clk.advance(time.Second)
	recovered := 0
	for range 200 {
		if g.AdmitN(ctx, "tnA", MeterResults, 1) {
			recovered++
		}
	}
	if recovered < 100 || recovered > 101 {
		t.Fatalf("A must recover its rate after the burst window: %d", recovered)
	}
	// The accounting surfaces all of it.
	snap := g.SnapshotTenant(ctx, "tnA")
	c := snap.Ingest[MeterResults]
	if c.ShedUnits == 0 || c.AdmittedUnits != int64(aAdmit+recovered) {
		t.Fatalf("accounting: %+v", c)
	}
}

// TestNoisyNeighborLatencySLO is the named noisy-neighbor test (the seed of
// the S48 load-test gate): a heavy tenant pushing 50× a modest tenant's
// volume through the SHARED sequential consumer must not breach the modest
// tenant's per-message latency SLO. The gate sheds the flood BEFORE the
// expensive section, so B's messages only ever wait behind bounded work.
func TestNoisyNeighborLatencySLO(t *testing.T) {
	src := &memSource{policies: map[string]Policy{
		"heavy": {ResultsPerSec: 200, BurstSeconds: 1},
	}}
	g := NewGate(Policy{}, src).WithPolicyTTL(time.Hour)
	ctx := context.Background()
	g.EffectivePolicy(ctx, "heavy")
	eventually(t, func() bool { return g.EffectivePolicy(ctx, "heavy").ResultsPerSec == 200 })

	const (
		storeWriteCost = 50 * time.Microsecond // the simulated expensive section
		totalMsgs      = 5000
		bEvery         = 50 // B sends 1 message per 50 of A's
		bLatencySLO    = 25 * time.Millisecond
		// DPR-231: the total admitted-neighbor work the modest tenant's stream
		// may wait behind. 800 admits (the shed bound below) cost 40ms; an
		// unshed 5000 cost 250ms.
		bLatencyBudget = 50 * time.Millisecond
	)
	// DPR-231: the latency oracle is COSTED FROM THE MODEL, not read off a wall
	// clock around time.Sleep. A 50µs sleep is a request to the OS timer, and
	// under load one sleep overshoots by tens of milliseconds — this test failed
	// at 47.8ms on a busy host, and the old bound could not have caught the
	// regression it was named for anyway: the loop interleaves one modest message
	// per 50 heavy ones, so a single modest message's window is one store write
	// whether the flood is shed or not. What shedding actually changes is how much
	// admitted work the modest tenant's stream waits behind IN TOTAL — 4900
	// unshed messages are 245ms of it — so that is the quantity asserted, and it
	// is arithmetic on the cost model rather than a measurement of the scheduler.
	var bWorstAdmit time.Duration
	var bShed, aAdmitted int
	for i := range totalMsgs {
		// The heavy tenant's message hits the shared loop.
		if g.AdmitN(ctx, "heavy", MeterResults, 1) {
			aAdmitted++
			time.Sleep(storeWriteCost) // only ADMITTED work costs anything
		}
		if i%bEvery != 0 {
			continue
		}
		// The modest tenant's message arrives now. Time the GATE only: AdmitN is
		// a token-bucket check and must never wait, which is a property of the
		// gate rather than of the host's timers.
		start := time.Now()
		admitted := g.AdmitN(ctx, "modest", MeterResults, 1)
		admitCost := time.Since(start)
		if !admitted {
			bShed++
			continue
		}
		time.Sleep(storeWriteCost)
		if admitCost > bWorstAdmit {
			bWorstAdmit = admitCost
		}
	}
	if bShed != 0 {
		t.Fatalf("the modest tenant must never be shed: %d", bShed)
	}
	// The whole latency budget the modest tenant's stream can lose to its
	// neighbor, costed by the model. Shed: ~200 admits, ~10ms. Un-shed: 5000
	// admits, 250ms — six times over.
	if queued := time.Duration(aAdmitted) * storeWriteCost; queued > bLatencyBudget {
		t.Fatalf("the modest tenant's stream waited behind %v of the neighbor's admitted work, over its %v budget (admitted %d)",
			queued, bLatencyBudget, aAdmitted)
	}
	// And the gate adds no latency of its own. This window is microseconds of
	// CPU, so it tolerates ordinary scheduling noise while still catching a gate
	// that starts blocking.
	if bWorstAdmit > bLatencySLO {
		t.Fatalf("the gate's own admission took %v for the modest tenant, over %v — AdmitN must never block", bWorstAdmit, bLatencySLO)
	}
	// The flood was genuinely bounded: a tiny fraction of 4900 made it in.
	if aAdmitted > 800 {
		t.Fatalf("the heavy tenant must be rate-bounded: admitted %d", aAdmitted)
	}
}

// TestQueryCostGuard is the named query-guard test: an over-budget tenant is
// rejected (429 at the transport) while another tenant queries freely — and
// a legitimately-busy tenant under its ceiling is NEVER falsely starved.
func TestQueryCostGuard(t *testing.T) {
	clk := newFakeClock()
	src := &memSource{policies: map[string]Policy{
		"tnA": {QueryConcurrency: 2, QueriesPerMin: 60},
	}}
	g := NewGate(Policy{}, src).WithNow(clk.now)
	ctx := context.Background()
	g.EffectivePolicy(ctx, "tnA")
	eventually(t, func() bool { return g.EffectivePolicy(ctx, "tnA").QueryConcurrency == 2 })

	// Concurrency: 2 in flight, the third rejects, release frees a slot.
	rel1, err1 := g.BeginQuery(ctx, "tnA")
	rel2, err2 := g.BeginQuery(ctx, "tnA")
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if _, err := g.BeginQuery(ctx, "tnA"); !errors.Is(err, ErrQueryConcurrency) {
		t.Fatalf("third in-flight query must reject: %v", err)
	}
	// The unbounded tenant is unaffected while A is saturated.
	relB, errB := g.BeginQuery(ctx, "tnB")
	if errB != nil {
		t.Fatalf("tenant B must not be affected: %v", errB)
	}
	relB()
	rel1()
	rel3, err3 := g.BeginQuery(ctx, "tnA")
	if err3 != nil {
		t.Fatalf("released slot must be reusable: %v", err3)
	}
	rel3()
	rel2()

	// Budget: A has already spent 3 of its 60-per-minute capacity. Spend the
	// remaining 57 back-to-back (the full-minute burst capacity), then the
	// next rejects with the budget error.
	for i := range 57 {
		rel, err := g.BeginQuery(ctx, "tnA")
		if err != nil {
			t.Fatalf("query %d within budget must admit: %v", i, err)
		}
		rel()
	}
	if _, err := g.BeginQuery(ctx, "tnA"); !errors.Is(err, ErrQueryBudget) {
		t.Fatalf("over-budget query must reject: %v", err)
	}
	// Refill restores service — bounded, not banned.
	clk.advance(2 * time.Second)
	rel, err := g.BeginQuery(ctx, "tnA")
	if err != nil {
		t.Fatalf("budget must refill: %v", err)
	}
	rel()

	// Never falsely starved: a tenant running EXACTLY at its budget rate
	// (1/s under 60/min) is admitted forever — zero rejections.
	clk.advance(time.Minute) // a fresh window
	for range 300 {
		clk.advance(time.Second)
		rel, err := g.BeginQuery(ctx, "tnA")
		if err != nil {
			t.Fatalf("a tenant at its sustained budget rate must never be rejected: %v", err)
		}
		rel()
	}
	snap := g.SnapshotTenant(ctx, "tnA")
	if snap.Queries.RejectedBudget != 1 || snap.Queries.RejectedConcurrency != 1 {
		t.Fatalf("query accounting: %+v", snap.Queries)
	}
}

func TestAQueryThatCanWaitGetsItsTurn(t *testing.T) {
	g := NewGate(Policy{QueryConcurrency: 1, QueriesPerMin: 1000}, nil)
	ctx := t.Context()
	first, err := g.BeginQuery(ctx, "tnA")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.AwaitQuery(ctx, "tnA", 50*time.Millisecond); !errors.Is(err, ErrQueryConcurrency) {
		t.Fatalf("the slot never came free: err = %v", err)
	}
	if got := g.SnapshotTenant(ctx, "tnA").Queries.RejectedConcurrency; got != 1 {
		t.Fatalf("one refused query is counted %d times", got)
	}
	turn := make(chan error, 1)
	go func() {
		release, err := g.AwaitQuery(ctx, "tnA", time.Minute)
		if err == nil {
			release()
		}
		turn <- err
	}()
	time.Sleep(3 * queryWaitLook)
	if other, err := g.BeginQuery(ctx, "tnB"); err != nil {
		t.Fatalf("a waiting query holds up another tenant: %v", err)
	} else {
		other()
	}
	first()
	if err := <-turn; err != nil {
		t.Fatalf("the slot came free: err = %v", err)
	}
	got := g.SnapshotTenant(ctx, "tnA").Queries
	if got.RejectedConcurrency != 1 || got.InFlight != 0 || got.Allowed != 2 {
		t.Fatalf("counters = %+v, want 1 refused, 2 allowed, none running", got)
	}
}

func TestQueryBudgetRequiresWholeTokenAfterFractionalRefill(t *testing.T) {
	clk := newFakeClock()
	g := NewGate(Policy{QueriesPerMin: 1}, nil).WithNow(clk.now)
	ctx := context.Background()

	release, err := g.BeginQuery(ctx, "tnA")
	if err != nil {
		t.Fatalf("initial query: %v", err)
	}
	release()

	// Half of one query token is not permission to execute one whole query.
	// Before this regression fix, take admitted here and drove tokens negative.
	clk.advance(30 * time.Second)
	if _, err := g.BeginQuery(ctx, "tnA"); !errors.Is(err, ErrQueryBudget) {
		t.Fatalf("half-token query error = %v, want %v", err, ErrQueryBudget)
	}

	// The rejected attempt does not consume the half-token. Once the other
	// half refills, exactly one full query is admitted again.
	clk.advance(30 * time.Second)
	release, err = g.BeginQuery(ctx, "tnA")
	if err != nil {
		t.Fatalf("fully-refilled query: %v", err)
	}
	release()
}

// TestBatchLargerThanBurstIsNotStarved: deficit semantics — a flow batch
// bigger than the bucket capacity admits (going negative) instead of being
// permanently rejected, then the tenant pays the deficit back in time.
func TestBatchLargerThanBurstIsNotStarved(t *testing.T) {
	clk := newFakeClock()
	src := &memSource{policies: map[string]Policy{
		"tnA": {FlowEventsPerSec: 100, BurstSeconds: 1}, // capacity 100
	}}
	g := NewGate(Policy{}, src).WithNow(clk.now)
	ctx := context.Background()
	g.EffectivePolicy(ctx, "tnA")
	eventually(t, func() bool { return g.EffectivePolicy(ctx, "tnA").FlowEventsPerSec == 100 })

	if !g.AdmitN(ctx, "tnA", MeterFlowEvents, 500) {
		t.Fatal("a batch larger than burst must admit once (deficit), not starve forever")
	}
	if g.AdmitN(ctx, "tnA", MeterFlowEvents, 1) {
		t.Fatal("the deficit must block further admission")
	}
	clk.advance(4 * time.Second) // deficit -400 + 400 refill = 0: still blocked
	if g.AdmitN(ctx, "tnA", MeterFlowEvents, 1) {
		t.Fatal("the deficit is repaid at the configured rate")
	}
	clk.advance(time.Second)
	if !g.AdmitN(ctx, "tnA", MeterFlowEvents, 1) {
		t.Fatal("after repayment the tenant flows again")
	}
}

func TestDeviceAndOTLPOverridesGateServedMeters(t *testing.T) {
	clk := newFakeClock()
	src := &memSource{policies: map[string]Policy{
		"tnA": {DeviceMetricsPerSec: 2, OTLPSeriesPerSec: 3, BurstSeconds: 1},
	}}
	g := NewGate(Policy{}, src).WithNow(clk.now)
	ctx := context.Background()
	g.EffectivePolicy(ctx, "tnA")
	eventually(t, func() bool {
		p := g.EffectivePolicy(ctx, "tnA")
		return p.DeviceMetricsPerSec == 2 && p.OTLPSeriesPerSec == 3
	})

	for range 2 {
		if !g.AdmitN(ctx, "tnA", MeterDeviceMetrics, 1) {
			t.Fatal("device metrics inside the per-tenant override must admit")
		}
	}
	if g.AdmitN(ctx, "tnA", MeterDeviceMetrics, 1) {
		t.Fatal("device metrics over the per-tenant override must shed")
	}
	for range 3 {
		if !g.AdmitN(ctx, "tnA", MeterOTLPSeries, 1) {
			t.Fatal("OTLP series inside the per-tenant override must admit")
		}
	}
	if g.AdmitN(ctx, "tnA", MeterOTLPSeries, 1) {
		t.Fatal("OTLP series over the per-tenant override must shed")
	}
	if snap := g.SnapshotTenant(ctx, "tnA"); snap.Ingest[MeterDeviceMetrics].ShedUnits != 1 ||
		snap.Ingest[MeterOTLPSeries].ShedUnits != 1 {
		t.Fatalf("device/OTLP shed accounting missing: %+v", snap.Ingest)
	}
}

// TestPolicyLifecycle: overrides apply after the async fetch; an outage keeps
// the last known per-tenant limit; Invalidate picks up a provider change
// without waiting for the TTL.
func TestPolicyLifecycle(t *testing.T) {
	src := &memSource{policies: map[string]Policy{}}
	defaults := Policy{ResultsPerSec: 1000}
	clock := newFakeClock()
	g := NewGate(defaults, src).WithPolicyTTL(time.Hour).WithNow(clock.now)
	ctx := context.Background()

	// No override: the deployment default is the effective policy.
	if p := g.EffectivePolicy(ctx, "tnA"); p.ResultsPerSec != 1000 {
		t.Fatalf("default: %+v", p)
	}
	// The provider sets an override + invalidates (the PUT path).
	src.mu.Lock()
	src.policies["tnA"] = Policy{ResultsPerSec: 50}
	src.mu.Unlock()
	g.Invalidate("tnA")
	g.EffectivePolicy(ctx, "tnA") // schedules the refresh
	eventually(t, func() bool { return g.EffectivePolicy(ctx, "tnA").ResultsPerSec == 50 })

	// Unset override fields inherit the deployment defaults.
	if p := g.EffectivePolicy(ctx, "tnA"); p.BurstSeconds != 10 {
		t.Fatalf("merged burst default: %+v", p)
	}

	// A policy-store outage must not silently widen this tenant's known limit
	// to the deployment default, including just after invalidation.
	src.mu.Lock()
	src.fail = true
	src.mu.Unlock()
	g.Invalidate("tnA")
	if got := g.EffectivePolicy(ctx, "tnA").ResultsPerSec; got != 50 {
		t.Fatalf("known tenant limit widened during outage: %v", got)
	}
	eventually(t, func() bool {
		sh := g.shardFor("tnA")
		sh.mu.Lock()
		defer sh.mu.Unlock()
		return !sh.tenants["tnA"].policyFetching && sh.tenants["tnA"].policy.ResultsPerSec == 50
	})
	if got := g.EffectivePolicy(ctx, "tnA").ResultsPerSec; got != 50 {
		t.Fatalf("failed refresh widened known tenant limit: %v", got)
	}
	src.mu.Lock()
	failedFetches := src.fetches
	src.fail = false
	src.policies["tnA"] = Policy{ResultsPerSec: 25}
	src.mu.Unlock()
	for range 10 {
		g.EffectivePolicy(ctx, "tnA")
	}
	src.mu.Lock()
	gotFetches := src.fetches
	src.mu.Unlock()
	if gotFetches != failedFetches {
		t.Fatalf("outage retry ignored backoff: %d -> %d fetches", failedFetches, gotFetches)
	}
	clock.advance(5 * time.Second)
	g.EffectivePolicy(ctx, "tnA")
	eventually(t, func() bool { return g.EffectivePolicy(ctx, "tnA").ResultsPerSec == 25 })
}

// TestUnlimitedByDefault: with nothing configured the gate admits everything
// and rejects nothing — small deployments pay nothing for fairness.
func TestUnlimitedByDefault(t *testing.T) {
	g := NewGate(Policy{}, nil)
	ctx := context.Background()
	for range 10000 {
		if !g.AdmitN(ctx, "tnA", MeterResults, 1) {
			t.Fatal("unbounded deployments must never shed")
		}
	}
	for range 100 {
		rel, err := g.BeginQuery(ctx, "tnA")
		if err != nil {
			t.Fatal(err)
		}
		rel()
	}
	snap := g.SnapshotTenant(ctx, "tnA")
	if snap.Ingest[MeterResults].ShedUnits != 0 || snap.Queries.RejectedBudget != 0 {
		t.Fatalf("nothing may be shed when unbounded: %+v", snap)
	}
}

// A router tells its whole table as fast as it is read. Refusing it would make it begin again, so it waits.
func TestAConnectionOverItsBudgetWaits(t *testing.T) {
	g := NewGate(Policy{IngestBytesPerSec: 100_000, BurstSeconds: 1}, nil)
	began := time.Now()
	for _, tenant := range []string{"busy", "busy", "other"} { // the first may go into debt, the second waits half a second for it
		if err := g.AwaitN(t.Context(), tenant, MeterRouteBytes, 150_000); err != nil {
			t.Fatal(err)
		}
		if tenant == "other" && time.Since(began) > 5*time.Second {
			t.Errorf("a tenant waited for the debt of another one")
		}
	}
	if waited := time.Since(began); waited < 400*time.Millisecond {
		t.Errorf("300,000 bytes went through in %s, at 100,000 a second", waited)
	}
	snapshot := g.SnapshotTenant(t.Context(), "busy")
	if c := snapshot.Ingest[MeterRouteBytes]; c.AdmittedCalls != 2 || c.AdmittedUnits != 300_000 || c.ShedCalls != 0 {
		t.Errorf("the account says %+v", c)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := g.AwaitN(ctx, "busy", MeterRouteBytes, 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a stream that ended while it waited: %v", err)
	}
	if err := NewGate(Policy{}, nil).AwaitN(t.Context(), "free", MeterRouteBytes, 1<<40); err != nil {
		t.Errorf("without a limit: %v", err)
	}
}
