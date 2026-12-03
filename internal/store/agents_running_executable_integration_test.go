// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// A measurement is renewed only by a heartbeat carrying the registered
// digest, is cleared by a registration without one, and stays in its tenant.
func TestAgentRunningExecutableIsRenewedOnlyByItsOwnDigest(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	sfx := fmt.Sprintf("%d", time.Now().UnixNano())
	owner, err := NewTenants(pool).Create(ctx, "exe-a-"+sfx, "A")
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := NewTenants(pool).Create(ctx, "exe-b-"+sfx, "B")
	if err != nil {
		t.Fatal(err)
	}
	id := covUUID(t)
	digest, other := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	read := func(tenant string) *RunningExecutable {
		var got *RunningExecutable
		inTenant(ctx, t, pool, tenant, func(ctx context.Context, s tenancy.Scope) error {
			a, err := (Agents{}).Get(ctx, s, id)
			if err == nil {
				got = a.RunningExecutable
			}
			return nil
		})
		return got
	}
	beat := func(reported string) {
		inTenant(ctx, t, pool, owner.ID, func(ctx context.Context, s tenancy.Scope) error {
			return (Agents{}).HeartbeatBatchExecutables(ctx, s, []string{id}, []uint64{0}, []string{reported})
		})
	}
	inTenant(ctx, t, pool, owner.ID, func(ctx context.Context, s tenancy.Scope) error {
		if _, err := (Agents{}).Register(ctx, s, id, "exe-"+sfx, "host", "0.2.0",
			"spiffe://probectl/tenant/"+owner.ID+"/agent/"+id, []string{"icmp"}); err != nil {
			return err
		}
		return (Agents{}).RecordRunningExecutable(ctx, s, id, "linux/amd64", digest)
	})
	first := read(owner.ID)
	if first == nil || first.Platform != "linux/amd64" || first.Digest != digest || first.MeasuredAt.IsZero() {
		t.Fatalf("the registered measurement was not stored: %+v", first)
	}
	if read(sibling.ID) != nil {
		t.Fatal("another tenant read the agent's measurement")
	}
	for _, reported := range []string{"", other} {
		time.Sleep(5 * time.Millisecond)
		beat(reported)
		if got := read(owner.ID); got == nil || got.Digest != digest || !got.MeasuredAt.Equal(first.MeasuredAt) {
			t.Fatalf("a heartbeat reporting %q vouched for the registered measurement: %+v", reported, got)
		}
	}
	time.Sleep(5 * time.Millisecond)
	beat(digest)
	if got := read(owner.ID); got == nil || !got.MeasuredAt.After(first.MeasuredAt) {
		t.Fatalf("a heartbeat with the registered digest did not renew the measurement: %+v", got)
	}
	inTenant(ctx, t, pool, owner.ID, func(ctx context.Context, s tenancy.Scope) error {
		return (Agents{}).RecordRunningExecutable(ctx, s, id, "linux/amd64", "sha256:short")
	})
	if got := read(owner.ID); got != nil {
		t.Fatalf("a registration without a well-formed measurement kept the old one: %+v", got)
	}
}

// The collector mark is confined to its tenant, takes only known planes, and
// is cleared by the registration upsert the gRPC agent channel performs.
func TestAgentCollectorPlaneIsTenantScopedAndClearedByAgentRegistration(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	sfx := fmt.Sprintf("%d", time.Now().UnixNano())
	owner, err := NewTenants(pool).Create(ctx, "col-a-"+sfx, "A")
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := NewTenants(pool).Create(ctx, "col-b-"+sfx, "B")
	if err != nil {
		t.Fatal(err)
	}
	id := covUUID(t)
	plane := func() string {
		var got string
		inTenant(ctx, t, pool, owner.ID, func(ctx context.Context, s tenancy.Scope) error {
			a, err := (Agents{}).Get(ctx, s, id)
			if err != nil {
				return err
			}
			got = a.CollectorPlane
			return nil
		})
		return got
	}
	register := func(ctx context.Context, s tenancy.Scope) error {
		_, err := (Agents{}).Register(ctx, s, id, "col-"+sfx, "host", "",
			"spiffe://probectl/tenant/"+owner.ID+"/agent/"+id, []string{"collector", "flow"})
		return err
	}
	mark := func(tenant, value string) error {
		return tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), pool,
			func(ctx context.Context, s tenancy.Scope) error { return (Agents{}).MarkCollector(ctx, s, id, value) })
	}
	inTenant(ctx, t, pool, owner.ID, register)
	if got := plane(); got != "" {
		t.Fatalf("a row nobody marked reads as collector %q", got)
	}
	if err := mark(owner.ID, "flow"); err != nil {
		t.Fatal(err)
	}
	if got := plane(); got != "flow" {
		t.Fatalf("collector plane = %q, want flow", got)
	}
	if err := mark(sibling.ID, "bmp"); err == nil {
		t.Fatal("another tenant marked this tenant's registry row")
	}
	if err := mark(owner.ID, "not-a-plane"); err == nil {
		t.Fatal("an unknown collector plane was stored")
	}
	if got := plane(); got != "flow" {
		t.Fatalf("collector plane after the refused marks = %q, want flow", got)
	}
	inTenant(ctx, t, pool, owner.ID, register)
	if got := plane(); got != "" {
		t.Fatalf("a registration upsert kept the collector mark %q", got)
	}
}
