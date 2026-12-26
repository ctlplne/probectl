// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// On the night of 26 December 2026 a shop was slow for half a minute, and the person on call was told. Five minutes
// later its checkout answered with errors, and an hour later its certificate had expired. Both joined incidents that
// were open already, and nobody was told (DPR-1399).
func TestAChannelHearsOfATurnForTheWorse(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	owner, other := f.tenants[0], f.tenants[1]
	chat := &chatService{sent: map[string][]string{}}
	clock := time.Now().Add(time.Minute) // the database has a clock of its own
	messenger := NewIncidentMessenger(f.pool, alert.ChannelDeps{HTTPClient: chat}, f.server.log)
	messenger.now = func() time.Time { return clock }
	const slack = "https://hooks.example.com/services/T0/B0/"
	channel := func(tenant, name, incidents string) {
		t.Helper()
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			_, err := (store.NotificationChannels{}).Save(ctx, sc, store.NotificationChannel{Name: name, Incidents: incidents,
				Spec: alert.ChannelSpec{Type: alert.ChannelSlack, URL: slack + name}})
			return err
		})
	}
	signal := func(tenant, rule, title string, severity incident.Severity, at time.Time) string {
		t.Helper()
		sig := incident.Signal{TenantID: tenant, Plane: "network", Kind: "alert.firing", Severity: severity, Title: title, Summary: "The reason of " + rule, Target: "shop.example:443",
			OccurredAt: at, Attributes: map[string]string{"rule_id": rule, "agent_id": "a", "measurement": "checkout|a"}}
		if after, ends := strings.CutPrefix(rule, "end of "); ends {
			sig.Kind, sig.Ends, sig.Attributes["rule_id"] = "alert.resolved", true, after
		}
		inc, err := BuildCorrelator(f.pool, 10*time.Minute, f.server.log).Ingest(t.Context(), sig)
		if err != nil {
			t.Fatal(err)
		}
		return inc.ID
	}
	// heard are the first lines that a channel got since the last question.
	seen := map[string]int{}
	heard := func(name string) []string {
		t.Helper()
		for range 2 { // the second look has nothing to add
			for _, tenant := range f.tenants {
				if err := messenger.serve(t.Context(), tenancy.ID(tenant)); err != nil {
					t.Fatal(err)
				}
			}
		}
		chat.mu.Lock()
		defer chat.mu.Unlock()
		all := chat.sent[slack+name]
		fresh := slices.Clone(all[seen[name]:])
		seen[name] = len(all)
		return fresh
	}
	expect := func(when, name string, want ...string) {
		t.Helper()
		got := heard(name)
		if len(got) != len(want) {
			t.Fatalf("%s: %s heard %d messages, want %d: %q", when, name, len(got), len(want), got)
		}
		for i, part := range want {
			if !strings.Contains(got[i], part) {
				t.Errorf("%s: %s heard %q, want %q in it", when, name, got[i], part)
			}
		}
	}

	began := clock.Add(-21 * time.Minute)
	signal(owner, "slow", "Checkout: Slower than usual", incident.SeverityWarning, began)
	channel(owner, "late", "warning") // it asks when the incident is open already
	channel(owner, "all", "none")
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error { // and this one had asked before
		_, err := sc.Q.Exec(ctx, `UPDATE notification_channels SET incidents = 'warning' WHERE name = 'all'`)
		return err
	})
	channel(owner, "critical", "critical")
	channel(other, "neighbor", "info")

	expect("a slow page", "all", "🔴 *Checkout: Slower than usual: The reason of slow*\nprobectl (warning)")
	expect("a slow page", "late")
	expect("a slow page", "critical")

	id := signal(owner, "failing", "Checkout failing: it answered with status 500", incident.SeverityCritical, began.Add(5*time.Minute))
	const worse = "🔴 *Checkout failing: it answered with status 500: The reason of failing*\nprobectl (critical)"
	expect("the page fails", "all", worse+", worse than before: it began at "+began.UTC().Format("2 January 2006, 15:04:05 MST")+` as "Checkout: Slower than usual"`)
	expect("the page fails", "late", worse+", worse than before")
	expect("the page fails", "critical", worse)

	signal(owner, "loss", "Checkout: Packets lost", incident.SeverityWarning, began.Add(6*time.Minute))
	signal(owner, "certificate", "Checkout failing: its certificate has expired", incident.SeverityCritical, began.Add(7*time.Minute))
	for _, name := range []string{"all", "late", "critical"} {
		expect("no worse than before", name)
	}

	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `UPDATE incidents SET status = 'resolved', resolved_at = $2 WHERE id = $1`, id, began.Add(12*time.Minute))
		return err
	})
	for _, name := range []string{"all", "late", "critical"} {
		expect("it is over", name, "✅ *Over: Checkout failing: it answered with status 500")
	}

	// The way to the receiver is broken for an hour, and so is the page, for a part of that hour.
	chat.down = true
	id = signal(owner, "name server", "Names cannot be looked up", incident.SeverityCritical, clock)
	expect("nothing gets out", "all")
	for range 12 {
		clock = clock.Add(5 * time.Minute)
		expect("nothing gets out", "all")
	}
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := (store.Incidents{}).Resolve(ctx, sc, id)
		return err
	})
	expect("nothing gets out", "all")
	chat.down = false
	clock = clock.Add(5 * time.Minute)
	expect("the way is free again", "all", "✅ *Over: Names cannot be looked up")
	expect("the way is free again", "critical", "✅ *Over: Names cannot be looked up")

	// The person on call hears that it is over two minutes later and not when the incident closes, also that it is back.
	// From then on something that comes and goes is told once, at its end.
	clock = time.Now().Add(-30 * time.Minute) // a signal from the future counts as one of now
	id = signal(owner, "door", "The door is stuck", incident.SeverityCritical, clock)
	expect("it begins", "all", "🔴 *The door is stuck: The reason of door*\nprobectl (critical)")
	pass := func(d time.Duration) time.Time { clock = clock.Add(d); return clock }
	signal(owner, "end of door", "The door is free", incident.SeverityInfo, pass(3*time.Minute))
	expect("it is over", "all")
	pass(time.Minute)
	expect("it is over for a minute", "all")
	pass(time.Minute)
	expect("it is over for two minutes", "all", "✅ *Over: The door is stuck*\nprobectl (critical), over since "+clock.Add(-2*time.Minute).UTC().Format("2 January 2006, 15:04:05 MST")+" after 3 minutes and 0 seconds")
	expect("the other channel", "late", "✅ *Over: Names cannot be looked up", "🔴 *The door is stuck", "✅ *Over: The door is stuck")
	if again := signal(owner, "door", "The door is stuck", incident.SeverityCritical, pass(3*time.Minute)); again != id {
		t.Errorf("it came back as another incident, %s after %s", again, id)
	}
	expect("it is back", "all", "🔴 *Again: The door is stuck: The reason of door*\nprobectl (critical), again: it was over for a while")
	signal(owner, "end of door", "The door is free", incident.SeverityInfo, pass(time.Minute))
	pass(5 * time.Minute)
	expect("it comes and goes", "all")
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := (store.Incidents{}).Resolve(ctx, sc, id)
		return err
	})
	expect("it is closed", "all", "✅ *Over: The door is stuck")

	if got := heard("neighbor"); len(got) != 0 {
		t.Errorf("the other tenant heard %q", got)
	}
}
