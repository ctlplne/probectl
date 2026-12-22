// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package inventory

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMemoryViewStoreTenantIsolation(t *testing.T) {
	store := NewMemoryViewStore()
	store.now = fixed(time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC))
	a, err := store.Save(context.Background(), "tenant-a", "user-a", SaveViewInput{
		Surface: SurfaceEndpoints,
		Name:    "WiFi trouble",
		Filters: map[string]string{"cause": "wifi", "q": "anna"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Save(context.Background(), "tenant-b", "user-a", SaveViewInput{
		Surface: SurfaceEndpoints,
		Name:    "Tenant B",
		Filters: map[string]string{"cause": "none"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Save(context.Background(), "tenant-a", "user-b", SaveViewInput{
		Surface: SurfaceEndpoints,
		Name:    "Other user",
		Filters: map[string]string{"cause": "isp"},
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := store.List(context.Background(), "tenant-a", "user-a", SurfaceEndpoints)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != a.ID || rows[0].Filters["cause"] != "wifi" {
		t.Fatalf("tenant-a rows = %+v", rows)
	}
	if _, err := store.Get(context.Background(), "tenant-b", "user-a", a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("tenant-b opened tenant-a view: %v", err)
	}
	if _, err := store.Get(context.Background(), "tenant-a", "user-b", a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("user-b opened user-a view: %v", err)
	}
	for tenant, owner := range map[string]string{"tenant-b": "user-a", "tenant-a": "user-b"} {
		if _, err := store.Delete(context.Background(), tenant, owner, a.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s of %s deleted user-a's view: %v", owner, tenant, err)
		}
	}
	if gone, err := store.Delete(context.Background(), "tenant-a", "user-a", a.ID); err != nil || gone.Name != "WiFi trouble" {
		t.Fatalf("delete = %+v, %v", gone, err)
	}
	if _, err := store.Get(context.Background(), "tenant-a", "user-a", a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a deleted view was still there: %v", err)
	}
	// Every page that offers to save a view can.
	for _, surface := range []string{SurfaceTopology, SurfaceFlow} {
		if _, err := store.Save(context.Background(), "tenant-a", "user-a", SaveViewInput{Surface: surface, Name: "mine"}); err != nil {
			t.Fatalf("save a view of %s: %v", surface, err)
		}
	}
}

func TestMemoryViewStoreValidation(t *testing.T) {
	store := NewMemoryViewStore()
	for name, input := range map[string]SaveViewInput{
		"no surface":  {Name: "x"},
		"bad surface": {Surface: "secrets", Name: "x"},
		"no name":     {Surface: SurfaceEndpoints},
	} {
		if _, err := store.Save(context.Background(), "tenant-a", "user-a", input); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	for _, surface := range []string{SurfaceEndpoints, SurfaceTargets, SurfaceAgents, SurfaceIncidents, SurfaceAlerts} {
		if _, err := store.Save(context.Background(), "tenant-a", "user-a", SaveViewInput{
			Surface: surface,
			Name:    surface,
		}); err != nil {
			t.Fatalf("surface %s rejected: %v", surface, err)
		}
	}
}

func fixed(t time.Time) func() time.Time {
	return func() time.Time {
		t = t.Add(time.Second)
		return t
	}
}
