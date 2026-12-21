// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package tsdb

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// FX-48 (F34): a raw PromQL query routes by the single tenant it pins; label
// names inside strings, grouping clauses and comments are not matchers, and
// anything that could reach two planes is refused.
func TestQueryTenantFindsTheOneTenantAQueryPins(t *testing.T) {
	for _, tc := range []struct {
		query, tenant string
		pinned, fail  bool
	}{
		{query: `up{tenant_id="t1"}`, tenant: "t1", pinned: true},
		{query: `{"tenant_id"="t1", __name__="up"}`, tenant: "t1", pinned: true},
		{query: `topk(5, max by (tenant_id, device) (timestamp({__name__=~"probectl_device_.+",tenant_id="t1",if_index!=""})))`, tenant: "t1", pinned: true},
		{query: `group by (__name__, tenant_id) ({tenant_id='t1', job="a"})`, tenant: "t1", pinned: true},
		{query: "rate(x{tenant_id=`t1`}[5m]) / rate(y{tenant_id=\"t1\"}[5m])", tenant: "t1", pinned: true},
		{query: `count({tenant_id="t1"}) # tenant_id="t2" is a comment`, tenant: "t1", pinned: true},
		{query: `x{job="tenant_id=\"t2\"", tenant_id="t1"}`, tenant: "t1", pinned: true},
		{query: `probectl_build_info`},
		{query: `up{tenant_id=""}`},
		{query: `sum by (tenant_id) (up)`},
		{query: `up{tenant_id=~"t1|t2"}`, fail: true},
		{query: `up{tenant_id!="t1"}`, fail: true},
		{query: `up{tenant_id="t1"} or up{tenant_id="t2"}`, fail: true},
		{query: `up{tenant_id="t1"} or up{tenant_id=""}`, fail: true},
		{query: `up{tenant_id="t1`, fail: true},
	} {
		tenant, pinned, err := queryTenant(tc.query)
		if tc.fail {
			if !errors.Is(err, ErrQueryTenantAmbiguous) {
				t.Errorf("%s: %q %v %v, want refused", tc.query, tenant, pinned, err)
			}
			continue
		}
		if err != nil || tenant != tc.tenant || pinned != tc.pinned {
			t.Errorf("%s: %q %v %v, want %q %v", tc.query, tenant, pinned, err, tc.tenant, tc.pinned)
		}
	}
}

// fakeTSDB records writes and answers queries; down makes every call fail.
type fakeTSDB struct {
	mu       sync.Mutex
	name     string
	down     bool
	written  map[string]int // tenant_id -> series
	global   int
	queries  []string
	deleted  []string
	rejected uint64
	closed   bool
}

var errFakeDown = errors.New("tsdb unreachable")

func newFakeTSDB(name string) *fakeTSDB { return &fakeTSDB{name: name, written: map[string]int{}} }

func (f *fakeTSDB) Write(_ context.Context, series []Series) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return errFakeDown
	}
	for _, s := range series {
		f.written[s.Labels[TenantLabel]]++
	}
	return nil
}

func (f *fakeTSDB) WriteGlobal(_ context.Context, series []Series) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.global += len(series)
	return nil
}

func (f *fakeTSDB) Close() error { f.closed = true; return nil }

func (f *fakeTSDB) InstantVector(_ context.Context, promql string) ([]LabeledSample, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, promql)
	return []LabeledSample{{Labels: map[string]string{"answered_by": f.name}}}, nil
}

func (f *fakeTSDB) InstantVectorAt(ctx context.Context, promql string, _ time.Time, _ int64) ([]LabeledSample, error) {
	return f.InstantVector(ctx, promql)
}

func (f *fakeTSDB) Count(_ context.Context, promql string) (float64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, promql)
	return 1, nil
}

func (f *fakeTSDB) DeleteTenant(_ context.Context, tenantID string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return 0, errFakeDown
	}
	f.deleted = append(f.deleted, tenantID)
	return 0, nil
}

func (f *fakeTSDB) RejectedPermanent() uint64 { return f.rejected }

var errResidencyRefused = errors.New("residency refused")

// tenantPlanes pins tenant "eu" to the eu TSDB, keeps "pooled" on the default
// TSDB and refuses "ap".
type tenantPlanes struct{ eu *fakeTSDB }

func (r tenantPlanes) WriterFor(_ context.Context, tenant string) (Writer, error) {
	switch tenant {
	case "eu":
		return r.eu, nil
	case "ap":
		return nil, errResidencyRefused
	default:
		return nil, nil
	}
}

func (r tenantPlanes) Writers() map[string]Writer { return map[string]Writer{"eu": r.eu} }

func sample(tenant string) Series {
	return Series{Metric: "probectl_test", Labels: map[string]string{TenantLabel: tenant}, Value: 1, TimeMillis: 1}
}

func TestRoutedWriterKeepsEachTenantsSeriesOnItsPlane(t *testing.T) {
	ctx := context.Background()
	def, eu := newFakeTSDB("default"), newFakeTSDB("eu")
	routed := Routed(def)
	if err := routed.Write(ctx, []Series{sample("eu")}); err != nil || def.written["eu"] != 1 {
		t.Fatal("with no router installed, the routed writer is the default writer")
	}
	SetTenantRouter(tenantPlanes{eu: eu})
	t.Cleanup(func() { SetTenantRouter(nil) })

	if err := routed.Write(ctx, []Series{sample("eu"), sample("pooled"), sample("eu")}); err != nil {
		t.Fatal(err)
	}
	if eu.written["eu"] != 2 || eu.written["pooled"] != 0 || def.written["pooled"] != 1 || def.written["eu"] != 1 {
		t.Fatalf("eu tsdb %v, default tsdb %v", eu.written, def.written)
	}
	if err := WriteGlobal(ctx, routed, []Series{{Metric: "probectl_build_info", Value: 1}}); err != nil || def.global != 1 || eu.global != 0 {
		t.Fatalf("global series left the default TSDB: %v", err)
	}

	// One plane down, one tenant refused: only those tenants fail.
	eu.down = true
	failed, err := routed.(partitionedWriter).WritePartitioned(ctx, []Series{sample("eu"), sample("pooled"), sample("ap")})
	if err != nil || len(failed) != 2 || !errors.Is(failed["eu"], errFakeDown) || !errors.Is(failed["ap"], errResidencyRefused) ||
		!strings.HasPrefix(failed["eu"].Error(), "plane eu tsdb: ") || def.written["pooled"] != 2 {
		t.Fatalf("partitioned write = %v %v (default %v)", failed, err, def.written)
	}
	if err := routed.Write(ctx, []Series{sample("pooled"), sample("ap")}); !errors.Is(err, errResidencyRefused) || def.written["pooled"] != 3 {
		t.Fatalf("a refused tenant blocked the rest, or was not reported: %v", err)
	}
	eu.down = false

	// Reads go where the queried tenant's series are.
	q := routed.(interface {
		InstantVector(context.Context, string) ([]LabeledSample, error)
		InstantVectorAt(context.Context, string, time.Time, int64) ([]LabeledSample, error)
		Count(context.Context, string) (float64, error)
	})
	for query, want := range map[string]string{`up{tenant_id="eu"}`: "eu", `up{tenant_id="pooled"}`: "default", `probectl_build_info`: "default"} {
		got, err := q.InstantVector(ctx, query)
		if err != nil || got[0].Labels["answered_by"] != want {
			t.Fatalf("%s answered by %v (%v), want %s", query, got, err, want)
		}
		if got, err := q.InstantVectorAt(ctx, query, time.Unix(1, 0), 1<<20); err != nil || got[0].Labels["answered_by"] != want {
			t.Fatalf("%s pinned read answered by %v (%v), want %s", query, got, err, want)
		}
	}
	if _, err := q.Count(ctx, `count(up{tenant_id="ap"})`); !errors.Is(err, errResidencyRefused) {
		t.Fatalf("a refused tenant's query was answered: %v", err)
	}
	if _, err := q.InstantVector(ctx, `up{tenant_id=~"eu|pooled"}`); !errors.Is(err, ErrQueryTenantAmbiguous) {
		t.Fatalf("a query spanning tenants was answered: %v", err)
	}

	// Erasure reaches every TSDB; statistics and closing cover them all.
	def.rejected, eu.rejected = 2, 3
	if _, err := routed.(interface {
		DeleteTenant(context.Context, string) (int, error)
	}).DeleteTenant(ctx, "eu"); err != nil || len(def.deleted) != 1 || len(eu.deleted) != 1 {
		t.Fatalf("erasure did not reach every TSDB: %v %v %v", err, def.deleted, eu.deleted)
	}
	if got := routed.(interface{ RejectedPermanent() uint64 }).RejectedPermanent(); got != 5 {
		t.Fatalf("rejected = %d, want the sum", got)
	}
	if err := routed.Close(); err != nil || !def.closed || !eu.closed {
		t.Fatalf("close did not cover every TSDB: %v", err)
	}
}

// allowFence admits every tenant's writes.
type allowFence struct{}

func (allowFence) WithTenantWrites(ctx context.Context, _ []string, write func(context.Context) error) error {
	return write(ctx)
}

func (allowFence) WithPartitionedTenantWrites(ctx context.Context, _ []string, write func(context.Context, map[string]error) error) error {
	return write(ctx, nil)
}

// Behind the lifecycle fence and the batching writer, a plane's outage fails
// only the callers whose tenants it holds.
func TestBatchedWritesFailOnlyTheTenantsOfADownPlane(t *testing.T) {
	ctx := context.Background()
	def, eu := newFakeTSDB("default"), newFakeTSDB("eu")
	eu.down = true
	SetTenantRouter(tenantPlanes{eu: eu})
	t.Cleanup(func() { SetTenantRouter(nil) })
	writer := WithTenantWriteFence(NewBatchingWriter(Routed(def), 100, 20*time.Millisecond), allowFence{})
	defer writer.Close()

	errs := map[string]error{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, tenant := range []string{"eu", "pooled"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := writer.Write(ctx, []Series{sample(tenant)})
			mu.Lock()
			errs[tenant] = err
			mu.Unlock()
		}()
	}
	wg.Wait()
	if !errors.Is(errs["eu"], errFakeDown) || errs["pooled"] != nil || def.written["pooled"] != 1 {
		got := make([]string, 0, len(errs))
		for tenant, err := range errs {
			got = append(got, tenant+"="+errString(err))
		}
		sort.Strings(got)
		t.Fatalf("callers got %v (default %v); want only eu's to fail", got, def.written)
	}
}

func errString(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}
