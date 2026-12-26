// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"context"
	"slices"
	"testing"
	"time"
)

// RTO-20: notification bookkeeping must survive a singleton-leader failover.
// Notification state (last-notified + firing-since) used to live ONLY in the
// leader's in-memory engine, so when the lease moved to another replica the
// fresh engine treated a still-firing alert as a brand-new firing and sent it
// AGAIN. These tests drive the REAL engine notify path and simulate failover
// with a fresh engine over the SAME persisted state (the engine half of the
// contract; the store half rides the integration suite, mirroring
// TestPersistedOpsRestoreSurvivesRestart).

// failoverFixture builds leaders that share one durable notification store (the
// alert_notifications table in prod) and one notification counter, so the count
// is "notifications delivered for ONE continuous firing across all leaders".
type failoverFixture struct {
	now       time.Time
	persisted map[string]NotifyState
	total     int
	src       *fakeSource
}

func newFailoverFixture() *failoverFixture {
	return &failoverFixture{
		now:       time.Unix(1_700_000_000, 0).UTC(),
		persisted: map[string]NotifyState{},
		src:       &fakeSource{samples: []Sample{sample(250, map[string]string{"target": "db", "tenant_id": "t-a"})}},
	}
}

// leader builds a fresh engine over the shared store + clock + counter, wired
// exactly as the control plane wires it (SetNotifyHook persists on delivery).
// The counter tracks FIRING notifications only — the quantity RTO-20 is about —
// so a recovery ("resolved") delivery is not mistaken for a re-notify.
func (f *failoverFixture) leader() *Engine {
	en := NewEngine(f.src, nil, discard(), WithAlertSink(func(_ context.Context, a Alert) {
		if a.State == StateFiring {
			f.total++
		}
	}))
	en.clock = func() time.Time { return f.now }
	en.SetNotifyHook(func(key string, ns NotifyState) { f.persisted[key] = ns })
	return en
}

// TestNotifyOnceSurvivesFailover: a renotify=0 ("notify once") alert that keeps
// firing across a leader failover is delivered exactly once, not twice.
func TestNotifyOnceSurvivesFailover(t *testing.T) {
	f := newFailoverFixture()
	rule := thresholdRule()
	rule.ForN = 1
	rule.RenotifySeconds = 0 // notify once

	// Leader A fires the alert and delivers the single notification.
	a := f.leader()
	if _, err := a.Evaluate(context.Background(), rule); err != nil {
		t.Fatal(err)
	}
	if f.total != 1 {
		t.Fatalf("leader A should notify once: total=%d, want 1", f.total)
	}
	if len(f.persisted) != 1 {
		t.Fatalf("the notify hook must persist notification state: have %d rows, want 1", len(f.persisted))
	}

	// Failover: leader A is killed; the alert keeps firing. A FRESH leader B
	// takes the lease and rehydrates the persisted notification state.
	f.now = f.now.Add(45 * time.Second)
	b := f.leader()
	b.RestoreNotifications(f.persisted)

	// Leader B evaluates the SAME still-firing series. It must NOT re-notify.
	if _, err := b.Evaluate(context.Background(), rule); err != nil {
		t.Fatal(err)
	}
	if f.total != 1 {
		t.Fatalf("RTO-20: a continuously-firing notify-once alert was re-sent after failover: total=%d, want 1", f.total)
	}
}

// TestRenotifyCadencePreservedAcrossFailover: a renotify>0 alert resumes its
// cadence relative to the PERSISTED last-notified after failover — the next
// notify is due per that timestamp, not immediately and not reset to now.
func TestRenotifyCadencePreservedAcrossFailover(t *testing.T) {
	f := newFailoverFixture()
	rule := thresholdRule()
	rule.ForN = 1
	rule.RenotifySeconds = 300 // renotify every 5 minutes

	// Leader A fires once at t0.
	a := f.leader()
	if _, err := a.Evaluate(context.Background(), rule); err != nil {
		t.Fatal(err)
	}
	if f.total != 1 {
		t.Fatalf("leader A first fire: total=%d, want 1", f.total)
	}

	// Failover 60s later — the 300s cadence has NOT elapsed.
	f.now = f.now.Add(60 * time.Second)
	b := f.leader()
	b.RestoreNotifications(f.persisted)

	// Still firing, only 60s since the persisted last-notified: no renotify.
	if _, err := b.Evaluate(context.Background(), rule); err != nil {
		t.Fatal(err)
	}
	if f.total != 1 {
		t.Fatalf("RTO-20: renotify cadence was reset by failover (re-sent too early): total=%d, want 1", f.total)
	}

	// Advance past the cadence measured from the ORIGINAL notify (t0+300s).
	f.now = f.now.Add(241 * time.Second) // t0 + 301s
	if _, err := b.Evaluate(context.Background(), rule); err != nil {
		t.Fatal(err)
	}
	if f.total != 2 {
		t.Fatalf("renotify should fire once the persisted cadence elapses: total=%d, want 2", f.total)
	}
}

// TestResolveClearsPersistedNotificationState: when a firing episode resolves,
// the engine clears its in-memory notification bookkeeping so a FUTURE episode
// of the same series notifies afresh (the control plane deletes the durable row
// in the same resolve hook). This guards the reset that makes the notify-once
// decision key off last-notified instead of firstFiring.
func TestResolveClearsPersistedNotificationState(t *testing.T) {
	f := newFailoverFixture()
	rule := thresholdRule()
	rule.ForN = 1
	rule.RenotifySeconds = 0

	en := f.leader()
	// Fire (notify 1).
	if _, err := en.Evaluate(context.Background(), rule); err != nil {
		t.Fatal(err)
	}
	// Resolve.
	f.src.samples = []Sample{sample(0, map[string]string{"target": "db", "tenant_id": "t-a"})}
	f.now = f.now.Add(time.Minute)
	if _, err := en.Evaluate(context.Background(), rule); err != nil {
		t.Fatal(err)
	}
	// Fire a NEW episode: it must notify again (notify 2), proving resolve reset
	// the last-notified rather than leaving it to suppress the new episode.
	f.src.samples = []Sample{sample(250, map[string]string{"target": "db", "tenant_id": "t-a"})}
	f.now = f.now.Add(time.Minute)
	if _, err := en.Evaluate(context.Background(), rule); err != nil {
		t.Fatal(err)
	}
	if f.total != 2 {
		t.Fatalf("a new firing episode after resolve must notify afresh: total=%d, want 2", f.total)
	}
}

// TestARecoveryDuringARestartIsTold: an alert that recovers while the control
// plane restarts resolves at the first look of the new evaluator. Before, the
// new one had not seen it fire and said nothing, so the page at the receiver
// and the incident stayed open.
func TestARecoveryDuringARestartIsTold(t *testing.T) {
	f := newFailoverFixture()
	rule := thresholdRule()
	rule.ForN = 2
	labels := map[string]string{"target": "db", "tenant_id": "t-a"}
	a := f.leader()
	for range 2 {
		if _, err := a.Evaluate(t.Context(), rule); err != nil {
			t.Fatal(err)
		}
	}
	began := f.now
	if len(f.persisted) != 1 {
		t.Fatalf("the first evaluator kept %d episodes, want 1", len(f.persisted))
	}

	restart := func() (*Engine, chan string) {
		en, forgotten := f.leader(), make(chan string, 2)
		en.SetResolveHook(func(key string) { forgotten <- key })
		en.RestoreNotifications(f.persisted)
		return en, forgotten
	}
	f.now = f.now.Add(time.Minute)

	// Still firing: it is the same episode, visible at once, and nobody is told again.
	still, _ := restart()
	if acted, err := still.Evaluate(t.Context(), rule); err != nil || len(acted) != 0 {
		t.Fatalf("a firing alert that goes on: acted %v, %v", acted, err)
	}
	if active := still.Active(); len(active) != 1 || !active[0].Since.Equal(began) {
		t.Fatalf("active after the restart = %+v, want the episode that began at %s", active, began)
	}

	// Recovered meanwhile: told once, and forgotten.
	f.src.samples = []Sample{sample(0, labels)}
	gone, forgotten := restart()
	acted, err := gone.Evaluate(t.Context(), rule)
	if err != nil || len(acted) != 1 || acted[0].State != StateResolved {
		t.Fatalf("a recovered alert: acted %+v, %v; want one resolution", acted, err)
	}
	select {
	case key := <-forgotten:
		if key != stateKey(rule.ID, labels) {
			t.Fatalf("forgot %q", key)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the persisted episode was not forgotten")
	}
	if acted, err := gone.Evaluate(t.Context(), rule); err != nil || len(acted) != 0 {
		t.Fatalf("a second look: acted %+v, %v", acted, err)
	}
	if f.total != 1 {
		t.Fatalf("told %d times that it fires, want once", f.total)
	}
}

// TestASilenceOutlivesARestart: the acknowledgment and the silence of a firing
// alert stay with it, and end with it.
func TestASilenceOutlivesARestart(t *testing.T) {
	f := newFailoverFixture()
	rule := thresholdRule()
	rule.ForN = 1
	key := stateKey(rule.ID, map[string]string{"target": "db", "tenant_id": "t-a"})
	en := f.leader()
	en.RestoreNotifications(map[string]NotifyState{key: {FiringSince: f.now.Add(-time.Hour), LastNotified: f.now.Add(-time.Hour)}})
	en.RestoreOps(map[string]RestoredOp{key: {SilencedUntil: f.now.Add(time.Hour), AckedBy: "ada@acme.example", AckedAt: f.now.Add(-time.Minute)}})
	if _, err := en.Evaluate(t.Context(), rule); err != nil {
		t.Fatal(err)
	}
	active := en.Active()
	if len(active) != 1 || active[0].AckedBy != "ada@acme.example" || active[0].SilencedUntil == nil || !active[0].SilencedUntil.Equal(f.now.Add(time.Hour)) {
		t.Fatalf("active = %+v, want the silence and the acknowledgment", active)
	}
}

// TestAnAlertOfSomethingThatIsGoneEnds: a deleted test or a removed agent sends nothing more, so
// its alert used to fire for ever. One whose test only runs seldom keeps firing until it says
// that it is well.
func TestAnAlertOfSomethingThatIsGoneEnds(t *testing.T) {
	f := newFailoverFixture()
	rule := thresholdRule()
	rule.ForN = 1
	labels := map[string]string{"target": "db", "tenant_id": "t-a"}
	other := map[string]string{"target": "web", "tenant_id": "t-a"}
	f.src.samples = []Sample{sample(1, labels), sample(1, other)}
	asked, gone := 0, false
	check := func(_ context.Context, metric string, series map[string]string, silent time.Duration) string {
		asked++
		if silent == 0 { // that one is still measured
			asked--
			return ""
		}
		if metric != rule.Metric || series["target"] != "db" || silent < askGoneEvery {
			t.Errorf("asked about %s of %v after %s", metric, series, silent)
		}
		if gone {
			return "is no longer measured: the test was deleted"
		}
		return ""
	}
	evaluate := func(en *Engine) []Alert {
		t.Helper()
		acted, err := en.Evaluate(t.Context(), rule)
		if err != nil {
			t.Fatal(err)
		}
		return acted
	}
	begin := func() (*Engine, chan string) {
		en, forgotten := f.leader(), make(chan string, 4)
		WithGoneCheck(check)(en)
		en.started = f.now
		en.SetResolveHook(func(key string) { forgotten <- key })
		return en, forgotten
	}

	en, forgotten := begin()
	if acted := evaluate(en); len(acted) != 2 {
		t.Fatalf("both must fire: %+v", acted)
	}
	f.src.samples = []Sample{sample(1, other)}
	if evaluate(en); asked != 0 {
		t.Fatal("a series that was read a moment ago is not silent")
	}
	f.now = f.now.Add(2 * time.Minute)
	for range 3 { // the same minute: one question is enough
		if acted := evaluate(en); len(acted) != 0 {
			t.Fatalf("a test that is only late keeps firing: %+v", acted)
		}
	}
	if asked != 1 || len(en.Active()) != 2 {
		t.Fatalf("asked %d times with %d alerts, want once and both", asked, len(en.Active()))
	}

	// A new evaluator never saw the series at all.
	next, told := begin()
	next.RestoreNotifications(f.persisted)
	gone = true
	f.now = f.now.Add(2 * time.Minute)
	for name, each := range map[string]struct {
		en        *Engine
		forgotten chan string
	}{"the evaluator that saw it fire": {en, forgotten}, "the one after a restart": {next, told}} {
		acted := evaluate(each.en)
		if len(acted) != 1 || acted[0].State != StateResolved || acted[0].Labels["target"] != "db" || acted[0].Reason != "is no longer measured: the test was deleted" {
			t.Fatalf("%s: %+v, want the end of db's alert", name, acted)
		}
		if key := <-each.forgotten; key != stateKey(rule.ID, labels) {
			t.Fatalf("%s forgot %q", name, key)
		}
		if active := each.en.Active(); len(active) != 1 || active[0].Labels["target"] != "web" {
			t.Fatalf("%s: active %+v, want only web", name, active)
		}
		if acted := evaluate(each.en); len(acted) != 0 {
			t.Fatalf("%s told it twice: %+v", name, acted)
		}
	}

	// Nothing at all is measured any more: the rule's last test is gone too.
	f.src.samples = nil
	check = func(context.Context, string, map[string]string, time.Duration) string { return "is no longer measured" }
	WithGoneCheck(check)(en)
	f.now = f.now.Add(2 * time.Minute)
	if acted := evaluate(en); len(acted) != 1 || acted[0].Labels["target"] != "web" {
		t.Fatalf("the last one: %+v", acted)
	}
}

// Twenty tests were deleted, and minutes later alarms came about them: their last values can still be read, and results
// that were on their way arrive after a restart (DPR-1426).
func TestADeletedTestRaisesNoAlarm(t *testing.T) {
	now := time.Now()
	source := &fakeSource{samples: []Sample{sample(0, map[string]string{"test_id": "deleted"}), sample(0, map[string]string{"test_id": "kept"})}}
	gone := true
	en := NewEngine(source, NewNotifier(ChannelDeps{}, nil), nil, WithGoneCheck(func(_ context.Context, _ string, labels map[string]string, _ time.Duration) string {
		if gone && labels["test_id"] == "deleted" {
			return "is no longer measured: the test was deleted"
		}
		return ""
	}))
	en.clock = func() time.Time { return now }
	rule := Rule{ID: "r", TenantID: "t", Name: "Test failing", Metric: ProbeSuccessMetric, Type: Threshold, Comparison: LT, Threshold: 1, ForN: 1, Enabled: true}
	evaluate := func() []string {
		t.Helper()
		acted, err := en.Evaluate(t.Context(), rule)
		if err != nil {
			t.Fatal(err)
		}
		said := make([]string, len(acted))
		for i, a := range acted {
			said[i] = a.Labels["test_id"] + " " + string(a.State)
		}
		return said
	}
	if got := evaluate(); !slices.Equal(got, []string{"kept firing"}) {
		t.Fatalf("%q, want an alarm about the test that exists", got)
	}
	gone = false
	if got := evaluate(); !slices.Equal(got, []string{"deleted firing"}) {
		t.Fatalf("%q, want one about the other", got)
	}
	gone = true // somebody deletes it while its alarm is on
	now = now.Add(30 * time.Second)
	evaluate()
	now = now.Add(time.Minute)
	if got := evaluate(); !slices.Equal(got, []string{"deleted resolved"}) || len(source.samples) != 2 {
		t.Fatalf("%q, want the end of the alarm, although its last value can still be read", got)
	}
}
