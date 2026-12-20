// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build !linux

package path

import "context"

// probeMTU needs Linux's IP_PMTUDISC_PROBE to send Don't Fragment probes from
// a raw socket; elsewhere it learns nothing.
func (t *icmpTracer) probeMTU(_ context.Context, _ Config, _ string) *MTUResult {
	return nil
}
