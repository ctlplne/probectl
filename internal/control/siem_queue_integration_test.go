// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/siem"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// siemStandIn accepts what it is sent, except payloads naming refused.
type siemStandIn struct {
	mu      sync.Mutex
	got     []string
	refused string
}

func (s *siemStandIn) Send(_ context.Context, payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refused != "" && strings.Contains(string(payload), s.refused) {
		return errors.New("503")
	}
	s.got = append(s.got, strings.Split(string(payload), "\n")...)
	return nil
}

func (s *siemStandIn) refuse(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refused = text
}

// with returns the accepted records that hold every one of parts.
func (s *siemStandIn) with(parts ...string) (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rec := range s.got {
		all := true
		for _, p := range parts {
			all = all && strings.Contains(rec, p)
		}
		if all {
			n++
		}
	}
	return n
}

func siemTestForwarder(t *testing.T, s siem.Sender) *siem.Forwarder {
	t.Helper()
	f, ok := siem.NewFormatter("ecs")
	if !ok {
		t.Fatal("no ecs formatter")
	}
	return siem.NewForwarder(f, s, siem.Config{RetryBackoff: 10 * time.Millisecond, MaxBackoff: 10 * time.Millisecond}, quietLog())
}

// The SIEM refuses one tenant's events. Neither the bus lane nor the other
// tenant waits for it, a restart loses nothing, and the events arrive once the
// SIEM takes them.
func TestSIEMQueueStallsOnlyTheTenantItConcerns(t *testing.T) {
	_, db := setupAPI(t)
	stuck, flowing := freshTenant(t, db, "siem-stuck"), freshTenant(t, db, "siem-flowing")
	soc := &siemStandIn{refused: stuck}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	start := func(limit int) (*SIEMQueue, func()) {
		q := NewSIEMQueue(db.Pool(), siemTestForwarder(t, soc), limit, quietLog())
		q.post = 100 * time.Millisecond
		run, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); _ = q.Run(run) }()
		return q, func() { cancel(); <-done }
	}
	send := func(q *SIEMQueue, tenant, action string) error {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return q.Enqueue(ctx, siem.Event{Time: time.Unix(1_800_000_000, 0), TenantID: tenant, Category: siem.CategoryThreat, Action: action})
	}
	waiting := func(tenant string) (n int64) {
		t.Helper()
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) (err error) {
			n, _, err = (store.SIEMQueue{}).Waiting(ctx, sc)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	eventually := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: stuck waits %d, flowing waits %d, sent %v", what, waiting(stuck), waiting(flowing), soc.got)
			}
		}
	}

	q, end := start(100)
	for i := range 3 {
		for _, tenant := range []string{stuck, flowing} {
			action := fmt.Sprintf("ndr.queue-%d", i)
			if err := errors.Join(send(q, tenant, action), send(q, tenant, action)); err != nil {
				t.Fatalf("the lane was held up: %v", err)
			}
		}
	}
	eventually("the other tenant's events", func() bool { return waiting(flowing) == 0 })
	if got := soc.with(flowing, "ndr.queue-"); got < 3 || soc.with(stuck) != 0 {
		t.Fatalf("the SIEM has %d of the flowing tenant's 3 events and %d of the stuck one's", got, soc.with(stuck))
	}
	end()
	if n := waiting(stuck); n != 3 {
		t.Fatalf("%d events wait after a restart, want 3 (each raised twice, queued once)", n)
	}

	// A full queue holds new events back rather than dropping them.
	q, end = start(3)
	if err := send(q, stuck, "ndr.queue-3"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a full queue answered %v, want it to wait", err)
	}
	if err := send(q, flowing, "ndr.queue-3"); err != nil {
		t.Fatalf("one tenant's full queue held up another: %v", err)
	}
	soc.refuse("")
	retry := func() bool { // the poller's round, without its 30 s wait
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(stuck)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			_, err := sc.Q.Exec(ctx, `UPDATE siem_queue SET next_try_at = now()`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		q.deliver(ctx, stuck)
		return waiting(stuck) == 0
	}
	eventually("the stuck tenant's events", retry)
	if got := soc.with(stuck, "ndr.queue-"); got != 3 {
		t.Fatalf("the SIEM has %d of the stuck tenant's events, want 3", got)
	}
	if err := q.sample(ctx, stuck); err != nil || len(q.waiting) != 0 {
		t.Fatalf("the metrics still count %v (%v)", q.waiting, err)
	}
	end()
}

// An event the database cannot take is kept in memory and still arrives.
func TestSIEMQueueKeepsAnEventTheDatabaseRefuses(t *testing.T) {
	_, db := setupAPI(t)
	soc := &siemStandIn{}
	fw := siemTestForwarder(t, soc)
	q := NewSIEMQueue(db.Pool(), fw, 10, quietLog())
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	go func() { _ = fw.Run(ctx) }()
	const unknown = "00000000-0000-4000-8000-00000000dead" // no such tenant: the insert fails
	if err := q.Enqueue(ctx, siem.Event{TenantID: unknown, Action: "ndr.unstored"}); err != nil {
		t.Fatal(err)
	}
	for soc.with("ndr.unstored") == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("the event was lost")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// The provider's audit stream reaches the provider's own SIEM and never the
// tenants', and a tenant's stream never reaches the provider's.
func TestProviderAuditStreamGoesOnlyToTheProvidersOwnSIEM(t *testing.T) {
	_, db := setupAPI(t)
	ctx := context.Background()
	tenant := freshTenant(t, db, "siem-provider")
	advance := func(seq int64) {
		t.Helper()
		if err := tenancy.InProvider(ctx, db.Pool(), func(ctx context.Context, q tenancy.Querier) error {
			return store.AdvanceProviderSIEMCursor(ctx, q, seq)
		}); err != nil {
			t.Fatal(err)
		}
	}
	head, err := audit.ProviderHeadSeq(ctx, db.Pool())
	if err != nil {
		t.Fatal(err)
	}
	advance(head) // other tests' events are not this one's business
	mark := fmt.Sprintf("m%d", time.Now().UnixNano())
	for _, action := range []string{"provider.operator_created", "provider.tenant_suspended"} {
		if _, err := audit.ProviderAppend(ctx, db.Pool(), "operator@"+mark, action, tenant, map[string]any{"token": "hunter2"}); err != nil {
			t.Fatal(err)
		}
	}
	appendAudit(t, db, tenant, "tenant-action-"+mark)

	mine, tenants := &siemStandIn{}, &siemStandIn{}
	provider := func(s siem.Sender) *ProviderSIEMPoller {
		return &ProviderSIEMPoller{pool: db.Pool(), fw: siemTestForwarder(t, s), redact: redactionSet(nil), interval: time.Hour, post: 200 * time.Millisecond, log: quietLog()}
	}
	mine.refuse(mark)
	if err := provider(mine).drain(ctx); err == nil {
		t.Fatal("a refused page was reported as sent")
	}
	mine.refuse("")
	for range 2 { // the second round, as after a restart, has nothing to send
		if err := provider(mine).drain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	poller := NewSIEMAuditPoller(db.Pool(), siemTestForwarder(t, tenants), nil, true, time.Hour, quietLog())
	if err := poller.drainTenant(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	if got := mine.with("operator@"+mark, "provider.operator_created", `"provider"`); got != 1 || mine.with("operator@"+mark) != 2 {
		t.Errorf("the provider's SIEM has %d operator_created events and %d in all, want 1 and 2", got, mine.with("operator@"+mark))
	}
	if mine.with("hunter2") != 0 {
		t.Error("a secret left with the provider stream")
	}
	if n := mine.with("tenant-action-" + mark); n != 0 {
		t.Errorf("the provider's SIEM has %d of the tenant's events", n)
	}
	if tenants.with("tenant-action-"+mark) != 1 || tenants.with("operator@"+mark) != 0 {
		t.Errorf("the tenants' SIEM has %d of the tenant's events and %d of the provider's", tenants.with("tenant-action-"+mark), tenants.with("operator@"+mark))
	}
}
