// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// bindFlowQueryContext turns an already authorized principal into the tenant
// scope required by saved-query repositories. An existing contradictory scope
// or credential is never replaced (docs/guardrails.md G7-1).
func bindFlowQueryContext(ctx context.Context, p *auth.Principal) (context.Context, error) {
	if p == nil || p.TenantID == "" {
		return nil, apierror.Forbidden("saved query tenant identity is required")
	}
	if tenant, ok := tenancy.FromContext(ctx); ok && tenant.String() != p.TenantID {
		return nil, apierror.Forbidden("saved query tenant scope does not match its credential")
	}
	if actor := auth.PrincipalFrom(ctx); actor != nil && (actor.TenantID != p.TenantID || actor.UserID != p.UserID) {
		return nil, apierror.Forbidden("saved query actor scope does not match its credential")
	}
	return tenancy.WithTenant(ctx, tenancy.ID(p.TenantID)), nil
}
