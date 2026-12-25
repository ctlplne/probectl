// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package incident

import (
	"context"
	"testing"
	"time"
)

func alertOf(rule, target, kind string, at time.Time) Signal {
	return Signal{TenantID: "t1", Plane: "network", Kind: "alert." + kind, Severity: SeverityCritical, Title: rule + " on " + target,
		Target: target, OccurredAt: at, Attributes: map[string]string{"rule_id": rule}, Ends: kind == "resolved"}
}

func ingestAll(t *testing.T, c *Correlator, signals ...Signal) []*Incident {
	t.Helper()
	found := make([]*Incident, len(signals))
	for i, s := range signals {
		inc, err := c.Ingest(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		found[i] = inc
	}
	return found
}

// A test that fails for four hours and then works again is one incident. The recovery used
// to open a second one, because it came later than the correlation window.
func TestARecoveryJoinsTheIncidentOfItsAlert(t *testing.T) {
	store := NewMemoryStore()
	c := NewCorrelator(store, 10*time.Minute, discard()).withClock(func() time.Time { return t0.Add(5 * time.Hour) })
	got := ingestAll(t, c,
		alertOf("down", "192.0.2.10", "firing", t0),
		alertOf("down", "192.0.2.99", "firing", t0.Add(2*time.Hour)), // another target of the same rule
		alertOf("slow", "192.0.2.10", "firing", t0.Add(3*time.Hour)), // another rule about the same target
		alertOf("down", "192.0.2.10", "resolved", t0.Add(4*time.Hour)))
	if store.Len() != 3 || got[3] == nil || got[3].ID != got[0].ID || got[3].SignalCount != 2 || !got[3].LastSeenAt.Equal(t0.Add(4*time.Hour)) {
		t.Fatalf("%d incidents, the recovery went to %+v, want the first one", store.Len(), got[3])
	}
	last := got[3].Signals[len(got[3].Signals)-1]
	if last.Attributes["correlation.rule"] != "alert_recovery_v1" || last.Attributes["correlation.parent_incident_id"] != got[0].ID {
		t.Fatalf("the recovery does not say why it is here: %v", last.Attributes)
	}
}

// A page that does not exist was hidden in an incident of the same site that had begun, and ended, before anybody
// tested that page. What comes back to the incident is its own trouble; what still goes on takes the others in.
func TestAnotherTestOfTheServiceStaysOutOfAnIncidentThatIsOver(t *testing.T) {
	const site, page = "https://shop.example/", "https://shop.example/no-such-page"
	measured := func(target, kind string, after time.Duration) Signal {
		s := alertOf("down", target, kind, t0.Add(after))
		s.Attributes["agent_id"] = "hq"
		s.Measured(MeasurementOf(target, target, "hq"))
		return s
	}
	for name, c := range map[string]struct {
		signals []Signal
		joins   bool
	}{
		"while it goes on":             {[]Signal{measured(site, "firing", 0), measured(page, "firing", 5*time.Minute)}, true},
		"after it is over":             {[]Signal{measured(site, "firing", 0), measured(site, "resolved", time.Minute), measured(page, "firing", 5*time.Minute)}, false},
		"its own trouble comes back":   {[]Signal{measured(site, "firing", 0), measured(site, "resolved", time.Minute), measured(site, "firing", 5*time.Minute)}, true},
		"it came back, and still goes": {[]Signal{measured(site, "firing", 0), measured(site, "resolved", time.Minute), measured(site, "firing", 2*time.Minute), measured(page, "firing", 5*time.Minute)}, true},
	} {
		store := NewMemoryStore()
		correlator := NewCorrelator(store, 10*time.Minute, discard()).withClock(func() time.Time { return t0.Add(time.Hour) })
		got := ingestAll(t, correlator, c.signals...)
		if joins := got[len(got)-1].ID == got[0].ID; joins != c.joins {
			t.Errorf("%s: the last signal joins the first incident: %t, want %t", name, joins, c.joins)
		}
	}
}

func TestARecoveryOpensNoIncident(t *testing.T) {
	store, told := NewMemoryStore(), 0
	c := NewCorrelator(store, 10*time.Minute, discard(), WithObserver(func(context.Context, *Incident, bool) { told++ }))
	if got := ingestAll(t, c, alertOf("down", "192.0.2.10", "resolved", t0)); got[0] != nil || store.Len() != 0 || told != 0 {
		t.Fatalf("a recovery without an incident became %+v, %d stored, %d told", got[0], store.Len(), told)
	}
	// A person closed the incident before the alert recovered.
	got := ingestAll(t, c, alertOf("down", "192.0.2.10", "firing", t0))
	store.get(got[0].ID).Status = StatusResolved
	if late := ingestAll(t, c, alertOf("down", "192.0.2.10", "resolved", t0.Add(time.Hour))); late[0] != nil || store.Len() != 1 {
		t.Fatalf("the recovery of a closed incident became %+v, %d stored", late[0], store.Len())
	}
}

// A detector reports a steady caller about once an hour for as long as it calls. That is
// one incident, not one every hour.
func TestTheSameDetectionJoinsItsOpenIncident(t *testing.T) {
	store := NewMemoryStore()
	c := NewCorrelator(store, 10*time.Minute, discard()).withClock(func() time.Time { return t0.Add(72 * time.Hour) })
	seen := func(target, title string, at time.Duration) Signal {
		return Signal{TenantID: "t1", Plane: "threat", Kind: "ndr.beaconing", Title: title, Target: target, OccurredAt: t0.Add(at), RepeatWithin: 24 * time.Hour}
	}
	const pair = "10.0.0.5→203.0.113.9:443"
	got := ingestAll(t, c, seen(pair, "Periodic beaconing", 0), seen(pair, "Periodic beaconing", time.Hour), seen(pair, "Periodic beaconing", 20*time.Hour),
		seen("10.0.0.6→203.0.113.9:443", "Periodic beaconing", time.Hour), // another caller
		seen(pair, "Egress volume anomaly", 30*time.Hour),                 // something else about the same pair
		seen(pair, "Periodic beaconing", 50*time.Hour))                    // back after more than a day
	if got[1].ID != got[0].ID || got[2].ID != got[0].ID {
		t.Error("the same detection opened another incident")
	}
	for i, inc := range got[3:] {
		if inc.ID == got[0].ID {
			t.Errorf("signal %d joined the first incident: %+v", i+3, inc)
		}
	}
	if rule := got[1].Signals[1].Attributes["correlation.rule"]; rule != "repeated_finding_v1" {
		t.Errorf("the repeat says it joined by %q", rule)
	}
}
