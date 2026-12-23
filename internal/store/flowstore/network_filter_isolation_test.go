// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build isolation

package flowstore

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestTrafficOfANetworkIsFoundByItsRangeInClickHouse(t *testing.T) {
	c, mark := chFlow(t), fmt.Sprintf("net-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		for _, tenant := range []string{mark + "-a", mark + "-b"} {
			_, _ = c.DeleteTenant(context.Background(), tenant)
		}
	})
	proveNetworkFilters(t, c, mark)
}
