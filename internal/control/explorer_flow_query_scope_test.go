// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"testing"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/tenancy"
)

func flowQueryTestTenant(ctx context.Context, tenant string) context.Context {
	return tenancy.WithTenant(ctx, tenancy.ID(tenant))
}

func TestFlowQueryServiceRefusesContradictoryTenantContext(t *testing.T) {
	actor := &auth.Principal{TenantID: "red", UserID: "alice"}
	if _, err := bindFlowQueryContext(flowQueryTestTenant(t.Context(), "blue"), actor); err == nil {
		t.Fatal("saved query service replaced an existing tenant context")
	}
	if ctx, err := bindFlowQueryContext(t.Context(), actor); err != nil {
		t.Fatal(err)
	} else if tenant, ok := tenancy.FromContext(ctx); !ok || tenant.String() != actor.TenantID {
		t.Fatal("authenticated tenant was not bound")
	}
	other := &auth.Principal{TenantID: "blue", UserID: "bob"}
	if _, err := bindFlowQueryContext(auth.WithPrincipal(t.Context(), actor), other); err == nil {
		t.Fatal("saved query service replaced an authenticated actor")
	}
}
