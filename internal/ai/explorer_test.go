// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"strings"
	"testing"
	"time"
)

func TestExplorerCanonicalCatalogAndPreview(t *testing.T) {
	if got := len(ExplorerTemplates()); got != 10 {
		t.Fatalf("canonical templates = %d, want 10", got)
	}
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	q, err := NormalizeExplorerQuery(ExplorerQuery{
		Question: "Show service dependencies", Source: ExplorerTopology,
		Dimensions: []string{"from", "to"}, Groupings: []string{"kind"},
		Measures: []string{"edges"}, Visualization: "topology",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	preview := ExplorerPreview(q)
	for _, want := range []string{"FROM topology", "TIME 2026-07-14T11:00:00Z", "GROUP BY kind", "MEASURE edges", "VIEW topology"} {
		if !strings.Contains(preview, want) {
			t.Fatalf("preview %q missing %q", preview, want)
		}
	}
}

// A form offers what ExplorerFields says, and starts a source with one of its templates: both have to be accepted.
func TestExplorerFieldsAreWhatAQueryAccepts(t *testing.T) {
	now := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	started := map[ExplorerSource]bool{}
	for _, template := range ExplorerTemplates() {
		started[template.Source] = true
		if _, err := NormalizeExplorerQuery(ExplorerQuery{
			Question: template.Question, Source: template.Source, Dimensions: template.Dimensions,
			Groupings: template.Groupings, Measures: template.Measures, Visualization: template.Visualization,
		}, now); err != nil {
			t.Errorf("template %s: %v", template.ID, err)
		}
	}
	for source, fields := range ExplorerFields() {
		if !started[source] {
			t.Errorf("no template starts the source %s", source)
		}
		for _, measure := range fields.Measures {
			if _, err := NormalizeExplorerQuery(ExplorerQuery{
				Question: "q", Source: source, Dimensions: fields.Dimensions[:1], Measures: []string{measure},
			}, now); err != nil {
				t.Errorf("%s offers %s: %v", source, measure, err)
			}
		}
	}
	_, err := NormalizeExplorerQuery(ExplorerQuery{Question: "q", Source: ExplorerPath, Measures: []string{"bps"}}, now)
	if err == nil || err.Error() != `the source "path" has no measure "bps"; it has loss_ratio, rtt_avg_ms` {
		t.Errorf("a refusal does not say what there is: %v", err)
	}
}

func TestExplorerRejectsSemanticTenantSelectors(t *testing.T) {
	for _, key := range []string{"tenant", "tenant_id", "tenant-id", "tenant.id"} {
		_, err := NormalizeExplorerQuery(ExplorerQuery{
			Question: "top talkers", Source: ExplorerFlow, Filters: map[string]string{key: "foreign"},
		}, time.Now())
		if err == nil || !strings.Contains(err.Error(), "authentication") {
			t.Fatalf("filter %q error = %v", key, err)
		}
	}
}

func TestExplorerAllowsExactTenantScopedChangeID(t *testing.T) {
	query, err := NormalizeExplorerQuery(ExplorerQuery{
		Question: "show this change", Source: ExplorerChanges,
		Filters: map[string]string{"id": "change-path"},
	}, time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("exact change selector: %v", err)
	}
	if query.Filters["id"] != "change-path" {
		t.Fatalf("exact selector was dropped: %+v", query.Filters)
	}
}
