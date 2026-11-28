// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package bgp_test

import (
	"regexp"
	"testing"
	"time"
)

var transferStockSQLIdentity = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

func waitTransferStock(t *testing.T, within time.Duration, ready func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		if ready() {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		select {
		case <-t.Context().Done():
			return false
		case <-time.After(250 * time.Millisecond):
		}
	}
}
