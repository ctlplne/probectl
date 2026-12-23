// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/flow"
)

// TestAQuestionMakesOnlyTheAddressTextsItUses: each text is a long expression
// that ClickHouse plans again for every output. A question that needs one must
// still get it, or it would compare and count empty texts.
func TestAQuestionMakesOnlyTheAddressTextsItUses(t *testing.T) {
	filter := func(field, value string) *flow.QueryFilterGroup {
		return &flow.QueryFilterGroup{Mode: "include", Match: "all", Conditions: []flow.QueryPredicate{{Field: field, Op: flow.QueryEqual, Values: []string{value}}}}
	}
	bytes := flow.QueryMetric{Measure: "bytes", Calculation: "total", Role: "primary"}
	for _, tc := range []struct {
		name string
		plan flow.QueryPlan
		want []string
	}{
		{"by port", flow.QueryPlan{GroupBy: []string{"dst_port"}, Metrics: []flow.QueryMetric{bytes}}, nil},
		{"by source", flow.QueryPlan{GroupBy: []string{"src_addr"}, Metrics: []flow.QueryMetric{bytes}}, []string{"src_addr"}},
		{"by pair", flow.QueryPlan{GroupBy: []string{"src_addr"}, MatrixWith: []string{"dst_addr"}, Metrics: []flow.QueryMetric{bytes}}, []string{"dst_addr", "src_addr"}},
		{"by source network", flow.QueryPlan{GroupBy: []string{"src_prefix"}, Metrics: []flow.QueryMetric{bytes}}, []string{"src_addr"}},
		{"counting destinations", flow.QueryPlan{GroupBy: []string{"dst_port"}, Metrics: []flow.QueryMetric{bytes, {Measure: "unique_dst", Calculation: "total"}}}, []string{"dst_addr"}},
		{"only one next hop", flow.QueryPlan{GroupBy: []string{"dst_port"}, Filter: filter("next_hop", "192.0.2.1"), Metrics: []flow.QueryMetric{bytes}}, []string{"next_hop"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sql, err := planFilteredCTE(tc.plan, sharedFlowsTable, chParams{}, flow.QueryVocabulary{}, false, nil, false, false)
			if err != nil {
				t.Fatal(err)
			}
			var made []string
			for _, column := range []string{"dst_addr", "next_hop", "src_addr"} {
				if strings.Contains(sql, explorerCanonicalAddressSQL(column)+" AS "+explorerAddressExpr(column)) {
					made = append(made, column)
				}
				if !strings.Contains(sql, " AS "+explorerAddressExpr(column)) {
					t.Errorf("%s has no column any more", column)
				}
			}
			if !slices.Equal(made, tc.want) {
				t.Errorf("made %v, want %v", made, tc.want)
			}
		})
	}
}
