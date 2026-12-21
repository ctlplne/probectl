// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package objectstore

import (
	"context"
	"errors"
	"testing"
)

const (
	pinnedTenant   = "0b9f7c1e-1111-4a5b-9c0d-000000000001"
	unpinnedTenant = "0b9f7c1e-2222-4a5b-9c0d-000000000002"
	refusedTenant  = "0b9f7c1e-3333-4a5b-9c0d-000000000003"
)

var errRefused = errors.New("residency refused")

// planeRouter pins one tenant to plane, keeps one on the default store and
// refuses a third.
type planeRouter struct{ plane Store }

func (r planeRouter) StoreFor(_ context.Context, tenantID string) (Store, error) {
	switch tenantID {
	case pinnedTenant:
		return r.plane, nil
	case refusedTenant:
		return nil, errRefused
	default:
		return nil, nil
	}
}

func (r planeRouter) Stores() []Store { return []Store{r.plane} }

func withRouter(t *testing.T, r TenantRouter) {
	t.Helper()
	SetTenantRouter(r)
	t.Cleanup(func() { SetTenantRouter(nil) })
}

// FX-48 (F34): each tenant's keys follow its residency plane; keys outside
// every tenant namespace stay on the default store; a refused tenant gets no
// read or write.
func TestRoutedStorePlacesEachTenantsKeysOnItsPlane(t *testing.T) {
	ctx := context.Background()
	def, plane := NewMemory(), NewMemory()
	routed := Routed(def)
	if err := routed.Put(ctx, "tenant/"+pinnedTenant+"/before.png", "image/png", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if def.Len() != 1 {
		t.Fatal("with no router installed, the routed store is the default store")
	}
	withRouter(t, planeRouter{plane: plane})

	for _, key := range []string{"tenant/" + pinnedTenant + "/a.png", "silo/" + pinnedTenant + "/b.json"} {
		if err := routed.Put(ctx, key, "application/octet-stream", []byte("pinned")); err != nil {
			t.Fatal(err)
		}
		if _, err := plane.Get(ctx, key); err != nil {
			t.Fatalf("%s did not land on the plane: %v", key, err)
		}
		if _, err := def.Get(ctx, key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s also landed on the default store", key)
		}
		if obj, err := routed.Get(ctx, key); err != nil || string(obj.Data) != "pinned" {
			t.Fatalf("routed read of %s: %v", key, err)
		}
	}
	if err := routed.Put(ctx, "tenant/"+unpinnedTenant+"/c.png", "image/png", []byte("y")); err != nil {
		t.Fatal(err)
	}
	if err := routed.Put(ctx, "probectl-health-probe", "text/plain", []byte("z")); err != nil {
		t.Fatal(err)
	}
	if def.Len() != 3 || plane.Len() != 2 {
		t.Fatalf("default holds %d, plane %d; want 3 and 2", def.Len(), plane.Len())
	}
	if err := routed.Put(ctx, "tenant/"+refusedTenant+"/d.png", "image/png", []byte("w")); !errors.Is(err, errRefused) {
		t.Fatalf("a refused tenant wrote an object: %v", err)
	}
	if _, err := routed.Get(ctx, "tenant/"+refusedTenant+"/d.png"); !errors.Is(err, errRefused) {
		t.Fatalf("a refused tenant read an object: %v", err)
	}
}

// Listing a tenant prefix reads only that tenant's store; a deployment-wide
// prefix covers every store; erasing a pinned tenant also clears copies
// written to the default store before it was pinned.
func TestRoutedStoreListsAndErasesAcrossStores(t *testing.T) {
	ctx := context.Background()
	def, plane := NewMemory(), NewMemory()
	routed := Routed(def)
	legacy := "tenant/" + pinnedTenant + "/legacy.png"
	if err := def.Put(ctx, legacy, "image/png", []byte("old")); err != nil {
		t.Fatal(err)
	}
	withRouter(t, planeRouter{plane: plane})
	for _, key := range []string{"tenant/" + pinnedTenant + "/new.png", "tenant/" + unpinnedTenant + "/c.png"} {
		if err := routed.Put(ctx, key, "image/png", []byte("v")); err != nil {
			t.Fatal(err)
		}
	}
	own, err := routed.List(ctx, "tenant/"+pinnedTenant+"/")
	if err != nil || len(own) != 1 || own[0] != "tenant/"+pinnedTenant+"/new.png" {
		t.Fatalf("a tenant listing reached outside its plane: %v %v", own, err)
	}
	all, err := routed.List(ctx, "tenant/")
	if err != nil || len(all) != 3 {
		t.Fatalf("a deployment-wide listing missed a store: %v %v", all, err)
	}
	if _, err := routed.ListLimited(ctx, "tenant/", 2); !errors.Is(err, ErrTooMany) {
		t.Fatalf("the listing limit ignored keys on the plane: %v", err)
	}
	n, err := routed.DeletePrefix(ctx, "tenant/"+pinnedTenant+"/")
	if err != nil || n != 2 || plane.Len() != 0 {
		t.Fatalf("erasure left a copy: deleted %d, plane holds %d, %v", n, plane.Len(), err)
	}
	if _, err := def.Get(ctx, legacy); !errors.Is(err, ErrNotFound) {
		t.Fatal("erasure left the pre-pinning copy on the default store")
	}
	if n, err := routed.DeletePrefix(ctx, "tenant/"+refusedTenant+"/"); !errors.Is(err, errRefused) || n != 0 {
		t.Fatalf("erasure of a refused tenant must report the refusal: %d %v", n, err)
	}
}
