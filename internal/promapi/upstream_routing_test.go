// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package promapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordingTSDB answers the Prometheus HTTP API and records every query.
type recordingTSDB struct {
	srv     *httptest.Server
	mu      sync.Mutex
	queries []string
	down    bool
}

func newRecordingTSDB(t *testing.T) *recordingTSDB {
	r := &recordingTSDB{}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_ = req.ParseForm()
		r.mu.Lock()
		down := r.down
		r.queries = append(r.queries, req.URL.Path+" "+req.Form.Get("query")+strings.Join(req.Form["match[]"], ","))
		r.mu.Unlock()
		if down {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[]}}`))
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *recordingTSDB) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.queries)
}

var errRefused = errors.New("residency refused")

type planeUpstreams struct{ eu *Upstream }

func (p planeUpstreams) UpstreamFor(_ context.Context, tenant string) (*Upstream, error) {
	switch tenant {
	case "eu":
		return p.eu, nil
	case "ap":
		return nil, errRefused
	default:
		return nil, nil
	}
}

func (p planeUpstreams) Upstreams() map[string]*Upstream { return map[string]*Upstream{"eu": p.eu} }

// FX-48 (F34): every read reaches the TSDB that holds its tenant's series; a
// refused tenant and a read spanning tenants reach none; the health ping
// names a plane whose TSDB is down.
func TestUpstreamReadsReachTheTenantsPlane(t *testing.T) {
	ctx := context.Background()
	def, eu := newRecordingTSDB(t), newRecordingTSDB(t)
	upstream := NewUpstreamWithClient(def.srv.URL, def.srv.Client())
	SetUpstreamRouter(planeUpstreams{eu: NewUpstreamWithClient(eu.srv.URL, eu.srv.Client())})
	t.Cleanup(func() { SetUpstreamRouter(nil) })
	sel := func(tenant string) Selector { return ForceTenant(Selector{Metric: "probectl_latency_ms"}, tenant) }
	now := time.Now().Truncate(time.Millisecond)

	reads := func(tenant string) []error {
		_, e1 := upstream.QueryInstant(ctx, sel(tenant), now)
		_, e2 := upstream.QueryRange(ctx, sel(tenant), now.Add(-time.Hour), now, "60s")
		_, e3 := upstream.Series(ctx, []Selector{sel(tenant)}, now.Add(-time.Hour), now)
		_, e4 := upstream.labelNames(ctx, []Selector{sel(tenant)}, now.Add(-time.Hour), now)
		_, e5 := upstream.labelValues(ctx, "device", []Selector{sel(tenant)}, now.Add(-time.Hour), now)
		_, e6 := upstream.ReadRawSamples(ctx, sel(tenant), now.Add(-time.Hour), now, 1<<20)
		return []error{e1, e2, e3, e4, e5, e6}
	}
	for _, err := range reads("eu") {
		if err != nil {
			t.Fatal(err)
		}
	}
	if eu.count() != 6 || def.count() != 0 {
		t.Fatalf("eu reads reached eu %d times and the default %d times", eu.count(), def.count())
	}
	for _, err := range reads("pooled") {
		if err != nil {
			t.Fatal(err)
		}
	}
	if eu.count() != 6 || def.count() != 6 {
		t.Fatalf("pooled reads left the default TSDB: eu %d, default %d", eu.count(), def.count())
	}
	for i, err := range reads("ap") {
		if !errors.Is(err, errRefused) {
			t.Fatalf("read %d of a refused tenant: %v", i, err)
		}
	}
	if _, err := upstream.Series(ctx, []Selector{sel("eu"), sel("pooled")}, now.Add(-time.Hour), now); !errors.Is(err, ErrUnscopedUpstreamQuery) {
		t.Fatalf("a read spanning two tenants was forwarded: %v", err)
	}
	if eu.count() != 6 || def.count() != 6 {
		t.Fatalf("a refused read reached a TSDB: eu %d, default %d", eu.count(), def.count())
	}

	if err := upstream.PingAll(ctx); err != nil {
		t.Fatalf("ping with every TSDB up: %v", err)
	}
	eu.mu.Lock()
	eu.down = true
	eu.mu.Unlock()
	if err := upstream.PingAll(ctx); err == nil || !strings.HasPrefix(err.Error(), "plane eu tsdb: ") {
		t.Fatalf("ping with eu's TSDB down = %v, want the eu plane named", err)
	}
}
