// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package pathstore

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/testsupport"
)

// TestClickHouseKeepsQuotesAndPathMTU stores a round whose routers quoted
// the probe and whose path-MTU probe met a narrow link in a real ClickHouse,
// and reads it back through Latest and History; an earlier round without
// them reads back without them. Set PROBECTL_PATHSTORE_URL.
func TestClickHouseKeepsQuotesAndPathMTU(t *testing.T) {
	base := os.Getenv("PROBECTL_PATHSTORE_URL")
	if base == "" {
		testsupport.SkipOrFatal(t, "set PROBECTL_PATHSTORE_URL to run the ClickHouse quotes and MTU test")
	}
	ch, err := newClickHouse(base)
	if err != nil {
		t.Fatalf("connect/schema: %v", err)
	}
	ctx := context.Background()
	tenant := fmt.Sprintf("itest-quotes-%d", time.Now().UnixNano())
	if err := ch.Save(ctx, tenant, samplePath()); err != nil {
		t.Fatalf("save the plain round: %v", err)
	}
	time.Sleep(10 * time.Millisecond)
	want := quotedPath()
	if err := ch.Save(ctx, tenant, want); err != nil {
		t.Fatalf("save the quoted round: %v", err)
	}
	got, ok, err := ch.Latest(ctx, tenant, want.Target)
	if err != nil || !ok {
		t.Fatalf("latest: ok=%v err=%v", ok, err)
	}
	assertSameQuotes(t, "latest", got, want)
	rounds, err := ch.History(ctx, tenant, want.Target, HistoryQuery{Limit: 10})
	if err != nil || len(rounds) != 2 {
		t.Fatalf("history: %d rounds, err %v", len(rounds), err)
	}
	assertSameQuotes(t, "history newest", &rounds[0].Path, want)
	assertSameQuotes(t, "history older", &rounds[1].Path, samplePath())
}

func assertSameQuotes(t *testing.T, what string, got, want *path.Path) {
	t.Helper()
	if !reflect.DeepEqual(got.ProbeDSCP, want.ProbeDSCP) || !reflect.DeepEqual(got.MTU, want.MTU) {
		t.Fatalf("%s: probe DSCP %v, MTU %+v; want %v, %+v", what, got.ProbeDSCP, got.MTU, want.ProbeDSCP, want.MTU)
	}
	for i := range want.Hops {
		g, w := got.Hops[i].Nodes[0], want.Hops[i].Nodes[0]
		if !reflect.DeepEqual(g.QuotedTOS, w.QuotedTOS) || g.QuotedSource != w.QuotedSource {
			t.Fatalf("%s hop %d: quoted TOS %v source %q; want %v %q", what, i+1, g.QuotedTOS, g.QuotedSource, w.QuotedTOS, w.QuotedSource)
		}
	}
}
