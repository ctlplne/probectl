// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// The deployment watches a bounded number of prefixes. One tenant with many used
// to stop everybody's visibility once the total passed the bound.
func TestSharedWatchListIsFairBetweenTenants(t *testing.T) {
	watch := func(tenant string, first, count int) tenantWatches {
		w := tenantWatches{tenant: tenancy.ID(tenant)}
		for i := range count {
			w.monitors = append(w.monitors, store.BGPVisibilityMonitor{ID: fmt.Sprintf("%s-%d", tenant, i),
				Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{198, byte(18 + first), byte(i), 0}), 24)})
		}
		return w
	}
	big, small, shares := watch("tenant-a", 0, 200), watch("tenant-b", 1, 3), watch("tenant-c", 0, 200)
	targets, left := shareWatchList([]tenantWatches{big, small, shares}, 10)
	if len(targets) != 10 {
		t.Fatalf("%d prefixes watched, want the bound of 10", len(targets))
	}
	for _, m := range small.monitors {
		if got := targets[m.Prefix]; len(got) != 1 || got[0].tenant != "tenant-b" || got[0].id != m.ID {
			t.Fatalf("the small tenant's %s is watched as %+v", m.Prefix, got)
		}
	}
	// tenant-c watches what tenant-a does, which takes no more room.
	if got := targets[big.monitors[0].Prefix]; len(got) != 2 || got[0].tenant != "tenant-a" || got[1].tenant != "tenant-c" {
		t.Fatalf("a shared prefix reaches %+v", got)
	}
	if want := (map[tenancy.ID]int{"tenant-a": 193, "tenant-c": 193}); !reflect.DeepEqual(left, want) {
		t.Fatalf("not watched: %v, want %v", left, want)
	}
	again, _ := shareWatchList([]tenantWatches{shares, big, small}, 10)
	if !reflect.DeepEqual(targets, again) {
		t.Fatal("the list depends on the order the tenants were read in, so every refresh would start over")
	}
	if targets, left := shareWatchList([]tenantWatches{small}, 10); len(targets) != 3 || len(left) != 0 {
		t.Fatalf("a list with room: %d watched, %v left", len(targets), left)
	}
}
