// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flow

import (
	"context"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// queryStorageTenant matches the explicit key to the authenticated context
// before a repository chooses a memory partition or opens a FORCE-RLS scope.
// No repository may create or overwrite the tenant identity supplied by its
// caller (docs/guardrails.md G7-1).
func queryStorageTenant(ctx context.Context, tenant string) bool {
	bound, ok := tenancy.FromContext(ctx)
	return ok && tenant != "" && bound.String() == tenant
}
