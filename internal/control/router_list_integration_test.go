// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Whoever asked to hear of routes that break their signed origin heard nothing once the list was too old, and took that
// for good news.
func TestAListThatIsTooOldIsTold(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	owner, other := f.tenants[0], f.tenants[1]
	for tenant, asks := range map[string]bool{owner: true, other: false} {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			_, err := (store.BGPVisibility{}).SaveMonitor(ctx, sc, store.BGPVisibilityMonitor{Prefix: netip.MustParsePrefix("198.51.100.0/24"),
				MinimumVisibleBasisPoints: 8000, ExpectedOrigins: []uint32{64510}, AlertOnOrigin: true, AlertOnRPKIInvalid: asks})
			return err
		})
	}
	var list opendata.RPKISnapshot
	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	watch := NewRouterWatch(f.pool, func() opendata.RPKISnapshot { return list }, 10*time.Minute, nil, slog.New(slog.DiscardHandler))
	watch.now = func() time.Time { return now }
	// signals are the ones of a tenant's incidents, the oldest first.
	signals := func(tenant string) (out []string) {
		t.Helper()
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			rows, err := sc.Q.Query(ctx, `SELECT kind || ': ' || title || '. ' || summary FROM incident_signals WHERE tenant_id = $1 ORDER BY occurred_at`, tenant)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var said string
				if err := rows.Scan(&said); err != nil {
					return err
				}
				out = append(out, said)
			}
			return rows.Err()
		})
		return out
	}
	expect := func(when string, want ...string) {
		t.Helper()
		now = now.Add(time.Minute)
		for _, tenant := range f.tenants {
			if err := watch.lookAtList(t.Context(), tenancy.ID(tenant)); err != nil {
				t.Fatal(err)
			}
		}
		if got := signals(owner); !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", when, got, want)
		}
		if got := signals(other); len(got) != 0 {
			t.Errorf("%s, a tenant that did not ask hears %q", when, got)
		}
	}
	resolve := func() {
		t.Helper()
		f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
			_, err := sc.Q.Exec(ctx, `UPDATE incidents SET status = 'resolved', resolved_at = $1 WHERE tenant_id = $2`, now, owner)
			return err
		})
	}
	made := func(hour int, current bool) {
		list = opendata.RPKISnapshot{Enabled: true, Current: current, ObservedAt: time.Date(2026, 12, 26, hour, 0, 0, 0, time.UTC)}
	}
	const first = "bgp.origins_old: The list of signed route origins is too old. It was made 26 December, 11:00 UTC. Until a newer one is there, nobody hears of a route that breaks its signed origin."
	const second = "bgp.origins_old: The list of signed route origins is too old. It was made 26 December, 14:00 UTC. Until a newer one is there, nobody hears of a route that breaks its signed origin."
	const over = "bgp.over: The list of signed route origins is current again. Routes are compared with it."

	expect("without a list")
	made(11, true)
	expect("with a good list")
	made(11, false)
	expect("when it is too old", first)
	expect("ten minutes later", first)
	resolve()
	expect("when somebody has closed the incident", first)
	made(14, true)
	expect("with a new list", first)
	made(14, false)
	expect("when that is too old, too", first, second)
	made(16, true)
	expect("with the next one", first, second, over)
	expect("and after that", first, second, over)
}
