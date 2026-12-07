// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flow

import (
	"context"
	"testing"

	"github.com/ctlplne/probectl/internal/tenancy"
)

func TestQueryConfigurationStorageRefusesContextTenantRebinding(t *testing.T) {
	const red, blue = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	redCtx := tenancy.WithTenant(t.Context(), tenancy.ID(red))
	blueCtx := tenancy.WithTenant(t.Context(), tenancy.ID(blue))
	filters := NewMemoryQueryFilterStore(0)
	filter, err := filters.SaveQueryFilter(blueCtx, blue, "owner", SaveQueryFilter{
		Name: "blue", Expression: QueryFilterGroup{Conditions: []QueryPredicate{{Field: "dst_port", Op: QueryEqual, Values: []string{"443"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := filters.GetQueryFilter(redCtx, blue, filter.ID); err == nil {
		t.Fatal("red context read blue filter")
	}
	if _, err := filters.ListQueryFilters(redCtx, blue, "", 10); err == nil {
		t.Fatal("red context listed blue filters")
	}
	if _, err := filters.GetQueryFilter(context.Background(), blue, filter.ID); err == nil {
		t.Fatal("missing context tenant read blue filter")
	}
	views := NewMemoryQueryViewStore(filters, 0)
	view, err := views.SaveQueryView(blueCtx, blue, "owner", SaveQueryView{Definition: queryViewFixture()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := views.GetQueryView(redCtx, blue, "owner", view.ID); err == nil {
		t.Fatal("red context read blue view")
	}
	if _, err := views.ListQueryViews(redCtx, blue, "owner", QueryViewList{}); err == nil {
		t.Fatal("red context listed blue views")
	}
	if _, err := views.GetQueryView(context.Background(), blue, "owner", view.ID); err == nil {
		t.Fatal("missing context tenant read blue view")
	}
}

func queryTestTenant(ctx context.Context, tenant string) context.Context {
	return tenancy.WithTenant(ctx, tenancy.ID(tenant))
}
