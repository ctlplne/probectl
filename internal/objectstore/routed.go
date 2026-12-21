// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package objectstore

import (
	"context"
	"errors"
	"io"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/google/uuid"
)

// Residency routing (FX-48, F34). A deployment can hold several object
// stores: its default and one per residency plane. Routed wraps the default
// store; once a TenantRouter is installed (the silo attach seam does it), each
// tenant's keys, "tenant/<id>/..." and "silo/<id>/...", go to the store that
// tenant's residency names. A key outside every tenant namespace stays on the
// default. With no router installed the routed store is the default store.

// TenantRouter places one tenant's objects.
type TenantRouter interface {
	// StoreFor returns the store that must hold tenantID's objects, nil for
	// the default store, or an error to refuse the operation (fail closed).
	StoreFor(ctx context.Context, tenantID string) (Store, error)
	// Stores lists the non-default stores a deployment-wide listing or
	// deletion must also cover.
	Stores() []Store
}

type routerBox struct{ r TenantRouter }

var tenantRouter atomic.Pointer[routerBox]

// SetTenantRouter installs r for every routed store (nil removes it).
func SetTenantRouter(r TenantRouter) {
	if r == nil {
		tenantRouter.Store(nil)
		return
	}
	tenantRouter.Store(&routerBox{r: r})
}

func currentTenantRouter() TenantRouter {
	if box := tenantRouter.Load(); box != nil {
		return box.r
	}
	return nil
}

type routedStore struct{ def Store }

// Routed returns a store that places each tenant's keys through the installed
// TenantRouter and everything else on def.
func Routed(def Store) Store { return &routedStore{def: def} }

// keyTenant returns the tenant whose namespace holds key or prefix. Tenant
// ids are UUIDs, so a prefix that stops inside the id ("tenant/3f2") names no
// single tenant and is listed or deleted across every store.
func keyTenant(key string) (string, bool) {
	parts := strings.SplitN(key, "/", 3)
	if len(parts) < 2 || (parts[0] != "tenant" && parts[0] != "silo") {
		return "", false
	}
	id, err := uuid.Parse(parts[1])
	if err != nil || id.String() != strings.ToLower(parts[1]) {
		return "", false
	}
	return parts[1], true
}

// storeFor resolves the store holding key; non-tenant keys use the default.
func (s *routedStore) storeFor(ctx context.Context, key string) (Store, error) {
	router := currentTenantRouter()
	if router == nil {
		return s.def, nil
	}
	tenant, ok := keyTenant(key)
	if !ok {
		return s.def, nil
	}
	store, err := router.StoreFor(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if store == nil {
		return s.def, nil
	}
	return store, nil
}

// all lists the default store and every routed store once.
func (s *routedStore) all() []Store {
	stores := []Store{s.def}
	if router := currentTenantRouter(); router != nil {
		for _, store := range router.Stores() {
			if store != nil && store != s.def {
				stores = append(stores, store)
			}
		}
	}
	return stores
}

func (s *routedStore) Put(ctx context.Context, key, contentType string, data []byte) error {
	store, err := s.storeFor(ctx, key)
	if err != nil {
		return err
	}
	return store.Put(ctx, key, contentType, data)
}

func (s *routedStore) Get(ctx context.Context, key string) (Object, error) {
	store, err := s.storeFor(ctx, key)
	if err != nil {
		return Object{}, err
	}
	return store.Get(ctx, key)
}

func (s *routedStore) GetLimited(ctx context.Context, key string, maxBytes int64) (Object, error) {
	store, err := s.storeFor(ctx, key)
	if err != nil {
		return Object{}, err
	}
	return store.GetLimited(ctx, key, maxBytes)
}

func (s *routedStore) CopyLimited(ctx context.Context, key string, dst io.Writer, maxBytes int64) (int64, error) {
	store, err := s.storeFor(ctx, key)
	if err != nil {
		return 0, err
	}
	return store.CopyLimited(ctx, key, dst, maxBytes)
}

func (s *routedStore) Stat(ctx context.Context, key string) (int64, bool, error) {
	store, err := s.storeFor(ctx, key)
	if err != nil {
		return 0, false, err
	}
	return store.Stat(ctx, key)
}

// listStores is the tenant's own store for a tenant prefix, else every store.
func (s *routedStore) listStores(ctx context.Context, prefix string) ([]Store, error) {
	if _, ok := keyTenant(prefix); ok {
		store, err := s.storeFor(ctx, prefix)
		if err != nil {
			return nil, err
		}
		return []Store{store}, nil
	}
	return s.all(), nil
}

func (s *routedStore) List(ctx context.Context, prefix string) ([]string, error) {
	stores, err := s.listStores(ctx, prefix)
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, store := range stores {
		found, err := store.List(ctx, prefix)
		if err != nil {
			return nil, err
		}
		keys = append(keys, found...)
	}
	return uniqueSorted(keys), nil
}

func (s *routedStore) ListLimited(ctx context.Context, prefix string, maxKeys int) ([]string, error) {
	stores, err := s.listStores(ctx, prefix)
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, store := range stores {
		found, err := store.ListLimited(ctx, prefix, maxKeys)
		if err != nil {
			return nil, err
		}
		keys = uniqueSorted(append(keys, found...))
		if len(keys) > maxKeys {
			return nil, ErrTooMany
		}
	}
	return keys, nil
}

// DeletePrefix removes the prefix everywhere it may live. For a tenant prefix
// that is the tenant's own store and the default store, so objects written
// before the tenant was pinned are erased too.
func (s *routedStore) DeletePrefix(ctx context.Context, prefix string) (int, error) {
	stores := s.all()
	if _, ok := keyTenant(prefix); ok {
		store, err := s.storeFor(ctx, prefix)
		if err != nil {
			// Erasure does not stop at a residency refusal: it deletes what the
			// default store holds and reports the refusal.
			n, derr := s.def.DeletePrefix(ctx, prefix)
			return n, errors.Join(err, derr)
		}
		stores = []Store{s.def}
		if store != s.def {
			stores = append(stores, store)
		}
	}
	total := 0
	for _, store := range stores {
		n, err := store.DeletePrefix(ctx, prefix)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func uniqueSorted(keys []string) []string {
	sort.Strings(keys)
	out := keys[:0]
	for i, key := range keys {
		if i == 0 || key != keys[i-1] {
			out = append(out, key)
		}
	}
	return out
}
