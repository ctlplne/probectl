// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The federation endpoint answers Prometheus text, not JSON. The command must
// print it exactly as served, with every repeated match[] selector passed on.
func TestMetricFederatePrintsTheExposition(t *testing.T) {
	const exposition = "probectl_probe_success{tenant_id=\"t-1\",test_id=\"x\"} 1 1700000000000\n"
	var selectors []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/prometheus/federate" {
			http.NotFound(w, r)
			return
		}
		selectors = r.URL.Query()["match[]"]
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="probectl-federate.prom"`)
		_, _ = w.Write([]byte(exposition))
	}))
	defer srv.Close()

	stdout, stderr, code := run(t, srv, "metric", "federate",
		"--query", `match[]={__name__=~"probectl_.*"}`, "--query", `match[]=up`)
	if code != 0 {
		t.Fatalf("probectl metric federate exited %d: %s", code, stderr)
	}
	if stdout != exposition {
		t.Fatalf("stdout = %q, want the exposition as served", stdout)
	}
	if len(selectors) != 2 || selectors[0] != `{__name__=~"probectl_.*"}` || selectors[1] != "up" {
		t.Fatalf("match[] selectors reached the server as %q", selectors)
	}
}
