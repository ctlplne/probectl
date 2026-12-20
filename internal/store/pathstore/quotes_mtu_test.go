// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pathstore

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store/chclient"
)

// quotedPath is a round whose routers quoted the probe (r1 as sent, r2
// re-marked and translated) and whose path-MTU probe met a 1400-byte link.
func quotedPath() *path.Path {
	ef, zero, dscp := uint8(46<<2), uint8(0), uint8(46)
	p := samplePath()
	p.Hops[0].Nodes[0].QuotedTOS, p.Hops[0].Nodes[0].QuotedSource = &ef, "10.0.0.9"
	p.Hops[1].Nodes[0].QuotedTOS, p.Hops[1].Nodes[0].QuotedSource = &zero, "203.0.113.4"
	p.ProbeDSCP = &dscp
	p.MTU = &path.MTUResult{Bytes: 1400, Reached: true, LinkMTU: 1450, Drops: []path.MTUDrop{{IP: "10.0.0.1", MTU: 1400}, {IP: "10.0.0.2", MTU: 0}}}
	return p
}

// The hop rows a round is stored as, written the way ClickHouse receives
// them and read back the way its answers are decoded, restore every quote
// and the path-MTU result; a round without them restores none, not zeros.
func TestStoredRowsKeepQuotesAndPathMTU(t *testing.T) {
	for name, want := range map[string]*path.Path{"with": quotedPath(), "without": samplePath()} {
		rows := hopRows("t1", "p1", "", "2026-12-20 09:00:00.000", true, want)
		var wire bytes.Buffer
		for _, row := range rows {
			line, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			wire.Write(append(line, '\n'))
		}
		decoded, err := chclient.Decode(wire.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		got := path.Path{}
		storedRoundExtras(&got, decoded[0])
		if !reflect.DeepEqual(got.ProbeDSCP, want.ProbeDSCP) || !reflect.DeepEqual(got.MTU, want.MTU) {
			t.Fatalf("%s: probe DSCP %v, MTU %+v; want %v, %+v", name, got.ProbeDSCP, got.MTU, want.ProbeDSCP, want.MTU)
		}
		for i, row := range decoded {
			node := want.Hops[i].Nodes[0]
			tos, source := storedQuotedTOS(row["quoted_tos"]), chToString(row["quoted_source"])
			if !reflect.DeepEqual(tos, node.QuotedTOS) || source != node.QuotedSource {
				t.Fatalf("%s hop %d: quoted TOS %v source %q; want %v %q", name, i+1, tos, source, node.QuotedTOS, node.QuotedSource)
			}
		}
	}
	// A cell a row does not carry (a round stored before the columns) is
	// absent, never a zero DSCP or a zero quote.
	legacy := path.Path{}
	storedRoundExtras(&legacy, map[string]any{})
	if legacy.ProbeDSCP != nil || legacy.MTU != nil || storedQuotedTOS(nil) != nil {
		t.Fatalf("legacy row restored %+v", legacy)
	}
}

// The memory store hands out copies: changing a returned round's quotes or
// MTU result leaves the stored round as it was.
func TestMemoryStoreCopiesQuotesAndPathMTU(t *testing.T) {
	m := NewMemory()
	ctx := context.Background()
	if err := m.Save(ctx, "t1", quotedPath()); err != nil {
		t.Fatal(err)
	}
	first, ok, err := m.Latest(ctx, "t1", "8.8.8.8")
	if err != nil || !ok {
		t.Fatalf("latest: %v %v", ok, err)
	}
	*first.ProbeDSCP, *first.Hops[0].Nodes[0].QuotedTOS = 1, 1
	first.MTU.Drops[0].MTU, first.MTU.Bytes = 9, 9
	again, _, _ := m.Latest(ctx, "t1", "8.8.8.8")
	want := quotedPath()
	if !reflect.DeepEqual(again.ProbeDSCP, want.ProbeDSCP) || !reflect.DeepEqual(again.MTU, want.MTU) ||
		!reflect.DeepEqual(again.Hops[0].Nodes[0].QuotedTOS, want.Hops[0].Nodes[0].QuotedTOS) {
		t.Fatalf("a caller's change reached the stored round: %+v %+v", again.ProbeDSCP, again.MTU)
	}
}
