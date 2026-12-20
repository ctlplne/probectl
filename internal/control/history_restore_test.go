// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/store"
)

// TestHistoryRestoreRunsEachTenantOnceThenOnceMore (FX-48, F41 and F43):
// each listed tenant is restored when first seen and once more after the
// second-pass delay; a failed read is tried again; an unlisted tenant is
// forgotten.
func TestHistoryRestoreRunsEachTenantOnceThenOnceMore(t *testing.T) {
	const red, blue = "00000000-0000-4000-8000-00000000c041", "00000000-0000-4000-8000-00000000c042"
	calls := map[string]int{}
	fail := true
	h := &historyRestore{what: "test", log: logging.New(io.Discard, "error", "json"), passes: []time.Duration{0, time.Hour},
		restore: func(_ context.Context, tenant string) (int, error) {
			calls[tenant]++
			if tenant == blue && fail {
				return 0, errors.New("flow store unavailable")
			}
			return 1, nil
		}}
	ctx := context.Background()
	tenants := []string{red, blue}
	h.due(ctx, tenants)
	h.due(ctx, tenants)
	if calls[red] != 1 || calls[blue] != 2 {
		t.Fatalf("calls = %v; want red once and blue retried", calls)
	}
	fail = false
	h.due(ctx, tenants)
	for key, attempt := range h.attempts {
		attempt.first = attempt.first.Add(-2 * time.Hour)
		h.attempts[key] = attempt
	}
	h.due(ctx, tenants)
	h.due(ctx, tenants)
	if calls[red] != 2 || calls[blue] != 4 {
		t.Fatalf("calls = %v; want red twice and blue's two passes after its retry", calls)
	}
	h.due(ctx, []string{red})
	if _, ok := h.attempts[blue]; ok {
		t.Fatal("a tenant no longer listed was not forgotten")
	}
}

// TestRestorersListOnlyActiveTenants: a suspended tenant is not restored.
func TestRestorersListOnlyActiveTenants(t *testing.T) {
	ids, err := activeTenantIDs(context.Background(), func(context.Context) ([]store.Tenant, error) {
		return []store.Tenant{{ID: "a", Status: "active"}, {ID: "b", Status: "suspended"}}, nil
	})
	if err != nil || len(ids) != 1 || ids[0] != "a" {
		t.Fatalf("ids = %v (%v)", ids, err)
	}
}

// TestRestorePassesRunAtStartupAMinuteLaterAndTenMinutesLater: the default
// schedule reads again a minute after startup, for what the pipelines wrote
// just after it, and ten minutes after, for a longer outage's backlog.
func TestRestorePassesRunAtStartupAMinuteLaterAndTenMinutesLater(t *testing.T) {
	first := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		done  int
		after time.Duration
		due   bool
	}{
		{0, 0, true}, {1, 59 * time.Second, false}, {1, time.Minute, true},
		{2, 9 * time.Minute, false}, {2, 10 * time.Minute, true}, {3, time.Hour, false},
	} {
		if got := restoreDue(nil, first, c.done, first.Add(c.after)); got != c.due {
			t.Fatalf("pass %d after %s: due = %t, want %t", c.done, c.after, got, c.due)
		}
	}
}
