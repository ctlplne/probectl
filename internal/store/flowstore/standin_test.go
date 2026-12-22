// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"net/http"
	"strings"
)

// standIn is a ClickHouse stand-in whose tables are up to date: it answers what
// the migrations ask about them and leaves every other request to the test.
type standIn func(http.ResponseWriter, *http.Request)

func (h standIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.URL.Query().Get("query"), "SELECT engine_full FROM system.tables") {
		if strings.HasSuffix(r.URL.Query().Get("param_name"), "_last") {
			return
		}
		_, _ = w.Write([]byte(`{"engine_full":"ReplacingMergeTree(first_write)"}` + "\n"))
		return
	}
	h(w, r)
}
