// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package incident

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

// officeSignal is an alert that a test of the company raises. The looks are what its agents see at
// that moment, so the signal brings the cause that the control plane would find.
func officeSignal(t *testing.T, at time.Time, looks []Look, names []string, which, rule string) Signal {
	t.Helper()
	found := FindCauses(looks)
	for i, name := range names {
		if name != which {
			continue
		}
		sig := Signal{TenantID: "t", Plane: "network", Kind: "alert.firing", Severity: SeverityCritical, OccurredAt: at,
			Target: looks[i].Host, Title: which + " failing",
			Attributes: map[string]string{"rule_id": rule, "test_id": looks[i].Host + looks[i].Peer, "agent_id": looks[i].Agent},
			Fits:       found.Fit(looks[i]), Touches: looks[i].Touches()}
		sig.Measured(MeasurementOf(looks[i].Host+looks[i].Peer, "", looks[i].Agent))
		if best := found.Best[i]; best != nil && best.ID.Kind != CauseHost {
			sig.Cause = &SharedCause{ID: best.ID, Title: "Connection trouble: " + best.ID.String(), Summary: "at " + at.Format(time.TimeOnly)}
			for _, f := range best.For {
				sig.Cause.Explains = append(sig.Cause.Explains, MeasurementOf(looks[f].Host+looks[f].Peer, "", looks[f].Agent))
			}
		}
		return sig
	}
	t.Fatalf("no measurement %s", which)
	return Signal{}
}

func newCompany(t *testing.T) (func(Signal) *Incident, *MemoryStore) {
	t.Helper()
	store := NewMemoryStore()
	c := NewCorrelator(store, 10*time.Minute, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return func(sig Signal) *Incident {
		t.Helper()
		inc, err := c.Ingest(context.Background(), sig)
		if err != nil {
			t.Fatal(err)
		}
		return inc
	}, store
}

// The office line of the evaluation of v0.7.12: pages, pings and calls fail one after the other
// within minutes, and made seven incidents of which none named the line.
func TestOneBadLineIsOneIncident(t *testing.T) {
	ingest, store := newCompany(t)
	start := time.Date(2026, 12, 25, 14, 38, 17, 0, time.UTC)

	looks, names := company(map[string]Trouble{"b>shop": NoAddress})
	first := ingest(officeSignal(t, start, looks, names, "b>shop", "failing"))
	if first.Cause != nil {
		t.Fatalf("one failure has the cause %+v already", first.Cause)
	}

	looks, names = company(map[string]Trouble{"b>shop": NoAddress, "b>login": BadWay, "b>crm": BadWay,
		"a>b ping": BadWay, "b>a ping": BadWay, "a>b call": BadWay, "b>a call": BadWay})
	for i, which := range []string{"b>crm", "a>b ping", "b>a ping", "a>b call", "b>a call"} {
		inc := ingest(officeSignal(t, start.Add(time.Duration(i+1)*time.Minute), looks, names, which, "lossy"))
		if inc.ID != first.ID {
			t.Errorf("%s opened another incident %q", which, inc.Title)
		}
	}
	inc := store.get(first.ID)
	if store.Len() != 1 || inc.Title != "Connection trouble: place:b" || inc.Cause == nil || inc.Cause.Of[0] != "b" {
		t.Fatalf("%d incidents, %q, cause %+v", store.Len(), inc.Title, inc.Cause)
	}
	if inc.Cause.Summary != "at 14:43:17" {
		t.Errorf("the summary is of %q, want the newest", inc.Cause.Summary)
	}

	// Hours later the line is still bad, and now the shop is down for the other office as well.
	looks, names = company(map[string]Trouble{"a>shop": BadWay, "b>shop": BadWay, "b>login": BadWay, "b>crm": BadWay,
		"a>b ping": BadWay, "b>a ping": BadWay, "a>b call": BadWay, "b>a call": BadWay})
	later := start.Add(5 * time.Hour)
	if inc := ingest(officeSignal(t, later, looks, names, "b>login", "failing")); inc.ID != first.ID {
		t.Errorf("a page that fails for the same line opened %q", inc.Title)
	}
	if inc := ingest(officeSignal(t, later.Add(time.Minute), looks, names, "a>shop", "failing")); inc.ID == first.ID {
		t.Error("the shop that is down for office A was hidden in the incident about the line of office B")
	}
}

// A page that fails for everybody is not renamed after an office whose line fails a little later.
func TestAnIncidentKeepsItsOwnReason(t *testing.T) {
	ingest, _ := newCompany(t)
	start := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	looks, names := company(map[string]Trouble{"a>crm": BadWay, "b>crm": BadWay})
	page := ingest(officeSignal(t, start, looks, names, "a>crm", "failing"))
	if again := ingest(officeSignal(t, start.Add(time.Minute), looks, names, "b>crm", "failing")); again.ID != page.ID {
		t.Error("the same page from another office opened a second incident")
	}
	looks, names = company(map[string]Trouble{"a>crm": BadWay, "b>crm": BadWay, "b>shop": BadWay, "b>login": BadWay,
		"a>b ping": BadWay, "b>a ping": BadWay, "a>b call": BadWay, "b>a call": BadWay})
	line := ingest(officeSignal(t, start.Add(3*time.Minute), looks, names, "b>shop", "failing"))
	if line.ID == page.ID || line.Title != "Connection trouble: place:b" {
		t.Errorf("the line is %q in the incident %s, want an incident of its own", line.Title, line.ID)
	}
}

// What looked like the way between two offices turns out to be the line of one of them.
func TestACauseMayGrowAndDoesNotShrink(t *testing.T) {
	ingest, store := newCompany(t)
	start := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	mesh := map[string]Trouble{"a>b ping": BadWay, "b>a ping": BadWay, "a>b call": BadWay, "b>a call": BadWay}
	looks, names := company(mesh)
	inc := ingest(officeSignal(t, start, looks, names, "a>b ping", "lossy"))
	if inc.Title != "Connection trouble: between:a|b" {
		t.Fatalf("title %q", inc.Title)
	}
	for _, page := range []string{"b>shop", "b>login", "b>crm"} {
		mesh[page] = BadWay
	}
	looks, names = company(mesh)
	if grown := ingest(officeSignal(t, start.Add(time.Minute), looks, names, "b>shop", "failing")); grown.ID != inc.ID || grown.Title != "Connection trouble: place:b" {
		t.Errorf("incident %s %q, want %s named after office B", grown.ID, grown.Title, inc.ID)
	}
	// Its pages work again, and the way between the two does not.
	for _, page := range []string{"b>shop", "b>login", "b>crm"} {
		mesh[page] = Fine
	}
	looks, names = company(mesh)
	if after := ingest(officeSignal(t, start.Add(2*time.Minute), looks, names, "b>a call", "poor")); after.ID != inc.ID || after.Title != "Connection trouble: place:b" {
		t.Errorf("incident %s %q, want the same one with the same title", after.ID, after.Title)
	}
	if store.Len() != 1 {
		t.Errorf("%d incidents, want 1", store.Len())
	}
}

// A route that somebody hijacks concerns the page behind it, whichever office sees the page fail.
func TestOtherPlanesStillJoinByTarget(t *testing.T) {
	ingest, _ := newCompany(t)
	now := time.Now()
	route := ingest(Signal{TenantID: "t", Plane: "bgp", Kind: "bgp.possible_hijack", Severity: SeverityCritical, Title: "Hijack",
		Target: "203.0.113.0/24", Prefix: "203.0.113.0/24", OccurredAt: now})
	page := ingest(Signal{TenantID: "t", Plane: "network", Kind: "alert.firing", Severity: SeverityCritical, Title: "crm failing",
		Target: "203.0.113.10:443", OccurredAt: now.Add(time.Minute), Attributes: map[string]string{"rule_id": "r", "measurement": "crm|a"}})
	if page.ID != route.ID {
		t.Error("a hijacked route and the page behind it are two incidents")
	}
}
