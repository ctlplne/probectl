// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package flowstore

import "testing"

func clickHouseWith(t *testing.T, tenant string, rows []Row) Store {
	t.Helper()
	store := explorerIntegrationStore(t)
	t.Cleanup(func() {
		cleanupExplorerFixtureTenant(t, store, tenant)
		cleanupExplorerFixtureTenant(t, store, tenant+"-neighbor")
		_ = store.Close()
	})
	if err := store.Insert(t.Context(), rows); err != nil {
		t.Fatal(err)
	}
	return store
}

// The database gives the same answers as the store in memory, through the tenant's own reader.
func TestTrafficOverSeveralRoutersCountsOnceInClickHouse(t *testing.T) { checkOnce(t, clickHouseWith) }

func TestASiteIsAskedForWhatPassedItInClickHouse(t *testing.T) { checkOnceBySite(t, clickHouseWith) }

func TestTheExplorerCountsTrafficOnceInClickHouse(t *testing.T) {
	checkOnceInExplorer(t, clickHouseWith)
}
