// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package promapi

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/store/tsdb"
)

// A family is every metric of one tenant that begins alike, with the values after the
// first moment and up to the last. Both backends agree.
func TestRawFamilyIsOneTenantsMetricsThatBeginAlike(t *testing.T) {
	from := time.UnixMilli(1_700_000_000_000)
	until := from.Add(time.Minute)
	stored := func(metric, tenant string, at time.Time) tsdb.Series {
		return tsdb.Series{Metric: metric, Labels: map[string]string{TenantLabel: tenant, "test_id": "t"}, Value: 1, TimeMillis: at.UnixMilli()}
	}
	local, err := RawFamily([]tsdb.Series{
		stored("probectl_probe_success", "a", from), // sent the last time
		stored("probectl_probe_success", "a", from.Add(time.Second)), stored("probectl_probe_loss", "a", until),
		stored("probectl_probe_success", "b", until), stored("probectl_agents", "a", until), stored("probectl_probe_success", "a", until.Add(1)),
	}, "a", "probectl_probe_", from, until)
	if err != nil || len(local) != 2 || len(local[0].Points) != 2 || local[1].Metric != "probectl_probe_loss" {
		t.Fatalf("the local family is %+v, %v", local, err)
	}

	var asked string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.FormValue("query")
		_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"__name__":"probectl_probe_loss","tenant_id":"a"},"values":[[%d,"2"]]}]}}`, until.Unix())
	}))
	defer upstream.Close()
	got, err := NewUpstream(upstream.URL).ReadRawFamily(t.Context(), "a", "probectl_probe_", from, until, 1<<20)
	if err != nil || len(got) != 1 || got[0].Metric != "probectl_probe_loss" || got[0].Points[0].Value != 2 {
		t.Fatalf("the upstream family is %+v, %v", got, err)
	}
	if want := `{__name__=~"probectl_probe_.+",tenant_id="a"}[60000ms]`; asked != want {
		t.Errorf("asked for %s, want %s", asked, want)
	}
	if _, err := NewUpstream(upstream.URL).ReadRawFamily(t.Context(), "a", `x"}`, from, until, 1<<20); err == nil {
		t.Error("a prefix that is no metric name was accepted")
	}
}
