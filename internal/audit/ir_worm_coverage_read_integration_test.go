// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration || isolation

package audit

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/objectstore"
	"github.com/ctlplne/probectl/internal/store"
)

// pausingCompanionStore holds a binder right after its companion object has
// landed and before its coverage row commits.
type pausingCompanionStore struct {
	objectstore.Store
	once    sync.Once
	landed  chan struct{}
	release chan struct{}
}

func (p *pausingCompanionStore) Put(
	ctx context.Context,
	key, contentType string,
	data []byte,
) error {
	if err := p.Store.Put(ctx, key, contentType, data); err != nil {
		return err
	}
	if strings.HasPrefix(key, irWORMPrefix) {
		p.once.Do(func() { close(p.landed) })
		<-p.release
	}
	return nil
}

type coverageRead struct {
	covered int64
	err     error
}

// An erasure or reveal that checks IR coverage while the WORM exporter is
// binding a segment must wait for that binding, not count its companion
// object against coverage that has not committed yet. Before the reader took
// the binder's lock, this read failed with "IR WORM companion inventory
// differs from signed coverage" and a scoped tenant erasure returned HTTP 500.
func TestIRWORMCoverageReaderWaitsForAnInFlightBinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	pool := isolatedIRWORMDatabase(t)

	tenant, err := store.NewTenants(pool).Create(ctx, "ir-worm-read", "IR WORM Read")
	if err != nil {
		t.Fatal(err)
	}
	_, irPublic, err := crypto.GenerateRSAOAEPKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	wrapOnly, err := crypto.NewRSAOAEPWrapProviderPEM(irPublic)
	if err != nil {
		t.Fatal(err)
	}
	signingPrivate, signingPublic, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	sidecar, err := NewIRStagePG(
		pool,
		integrationIRWORMKeys{tenant.ID: wrapOnly},
		signingPrivate,
		signingPublic,
	)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := ProviderAppendBreakGlass(
		ctx,
		pool,
		sidecar,
		"ir-worm-read-operator@example.test",
		"provider.breakglass_access",
		"grant-ir-worm-read",
		map[string]any{
			"tenant":  tenant.ID,
			"surface": "results.latest",
			"reason":  "investigate a routed outage",
		},
		IRAttribution{
			Operator: "ir-worm-read-operator@example.test",
			TenantID: tenant.ID,
			Grant:    "grant-ir-worm-read",
			Surface:  "results.latest",
			Consent:  "tenant-approved:tenant-admin",
			Outcome:  "accessed",
			Reason:   "investigate a routed outage",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	objects := objectstore.NewMemory()
	worm, err := NewWormExporterPG(pool, objects, signingPrivate, signingPublic, testLog())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := worm.ExportOnce(ctx); err != nil {
		t.Fatal(err)
	}
	segmentKey := fmt.Sprintf("%ssegment-%012d-%012d.json", wormPrefix, 1, protected.Seq)
	verified, err := worm.readVerifiedWORMSegment(ctx, segmentKey, "")
	if err != nil {
		t.Fatal(err)
	}

	paused := &pausingCompanionStore{
		Store:   objects,
		landed:  make(chan struct{}),
		release: make(chan struct{}),
	}
	bound := make(chan error, 1)
	go func() { bound <- sidecar.PersistWORMCompanion(ctx, paused, verified) }()
	var releaseOnce sync.Once
	finishBinding := func() error {
		releaseOnce.Do(func() { close(paused.release) })
		return <-bound
	}
	select {
	case <-paused.landed:
	case err := <-bound:
		t.Fatalf("the binder finished before its companion landed: %v", err)
	case <-ctx.Done():
		t.Fatal("the binder never wrote its companion")
	}

	read := make(chan coverageRead, 1)
	go func() {
		covered, err := sidecar.CoverageWatermark(ctx, objects, worm.readVerifiedWORMSegment)
		read <- coverageRead{covered: covered, err: err}
	}()
	// The reader must queue behind the binder's lock in Postgres. Finishing
	// first means it read the companion without its coverage row.
	queued := false
	for deadline := time.Now().Add(10 * time.Second); !queued; {
		select {
		case got := <-read:
			_ = finishBinding()
			t.Fatalf("coverage was read in the middle of a binding = (%d, %v), want the reader to wait for the binding to commit",
				got.covered, got.err)
		case <-time.After(20 * time.Millisecond):
		}
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS (
			  SELECT 1 FROM pg_locks
			   WHERE locktype = 'advisory' AND mode = 'ShareLock' AND NOT granted
			)`).Scan(&queued); err != nil {
			_ = finishBinding()
			t.Fatal(err)
		}
		if !queued && time.Now().After(deadline) {
			_ = finishBinding()
			t.Fatal("the coverage reader neither finished nor queued behind the binding")
		}
	}
	if err := finishBinding(); err != nil {
		t.Fatalf("the paused binder: %v", err)
	}
	got := <-read
	if got.err != nil || got.covered != protected.Seq {
		t.Fatalf("coverage after the binding committed = (%d, %v), want (%d, nil)",
			got.covered, got.err, protected.Seq)
	}
}
