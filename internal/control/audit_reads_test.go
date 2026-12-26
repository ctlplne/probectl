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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
)

// writtenRead is one record of the trail, as the test's own trail keeps it.
type writtenRead struct {
	actor, action string
	since         any
	until         any // when repeats are not counted any more
	closing       bool
}

// auditedReads is a server whose trail is a list, and a function that asks it as somebody, from somewhere.
func auditedReads(t *testing.T) (*Server, *[]writtenRead, *error, func(method, pattern string, facet auditFacet, who auth.Principal, from string) int) {
	t.Helper()
	s := New(&config.Config{AuthMode: "dev"}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	var trail []writtenRead
	var refuses error
	s.routeAudit = func(r *http.Request, action, _ string, data map[string]any) error {
		if refuses == nil {
			trail = append(trail, writtenRead{actor: auditActor(r), action: action, since: data["reads_since_last_record"], until: data["repeats_counted_until"]})
		}
		return refuses
	}
	s.routeAuditReplay = func(_ context.Context, _, actor, action, _ string, data map[string]any) error {
		if refuses == nil {
			trail = append(trail, writtenRead{actor: actor, action: action, since: data["reads_since_last_record"], closing: true})
			if data["last_read_at"] == nil || data["request_id"] != nil || data["repeats_counted_until"] != nil || data["ip"] == nil {
				t.Errorf("the record of the count says %v", data)
			}
		}
		return refuses
	}
	ask := func(method, pattern string, facet auditFacet, who auth.Principal, from string) int {
		t.Helper()
		answered := 0
		handler := s.auditRoute(apiRoute{Method: method, Pattern: pattern}, auditWrapped(facet), func(http.ResponseWriter, *http.Request) error { answered++; return nil })
		r := httptest.NewRequestWithContext(auth.WithPrincipal(t.Context(), &who), method, pattern, nil)
		r.RemoteAddr = from + ":4711"
		_ = handler(httptest.NewRecorder(), r)
		return answered
	}
	return s, &trail, &refuses, ask
}

// A page that is open asks for the same thing twice a minute. The trail says once that somebody reads it, and then how
// often, and it still names everybody, every place and every token by itself.
func TestTheTrailCountsWhatAPageRepeats(t *testing.T) {
	s, trail, _, ask := auditedReads(t)
	anna := auth.Principal{TenantID: "t", UserID: "u-anna", Email: "anna@example.com"}
	read := func(who auth.Principal, from string) {
		ask(http.MethodGet, "/v1/incidents", auditFacetSensitiveRead, who, from)
	}
	for range 20 {
		read(anna, "192.0.2.1")
	}
	token := anna
	token.CredentialID = "k1"
	other := auth.Principal{TenantID: "t", UserID: "u-ben", Email: "ben@example.com"}
	elsewhere := anna
	elsewhere.TenantID = "t2"
	read(token, "192.0.2.1")
	read(other, "192.0.2.1")
	read(anna, "192.0.2.2")
	read(elsewhere, "192.0.2.1")
	ask(http.MethodGet, "/v1/agents", auditFacetSensitiveRead, anna, "192.0.2.1")
	if len(*trail) != 6 {
		t.Fatalf("the trail has %d records, want one for each person, token, place, tenant and route: %+v", len(*trail), *trail)
	}
	// What changes something, exports or acts is there every time.
	*trail = nil
	for range 3 {
		ask(http.MethodPost, "/v1/tests", auditFacetMutation, anna, "192.0.2.1")
		ask(http.MethodGet, "/v1/slos/openslo", auditFacetExport, anna, "192.0.2.1")
		ask(http.MethodPost, "/v1/explorer/query", auditFacetSensitiveRead, anna, "192.0.2.1")
	}
	if len(*trail) != 9 {
		t.Fatalf("%d records of nine actions", len(*trail))
	}
	// When the server stops, the counts are written, and nothing is counted any more that nobody would write.
	*trail = nil
	s.closeReadRuns(t.Context(), true)
	if len(*trail) != 1 || (*trail)[0].since != 19 || !(*trail)[0].closing || (*trail)[0].actor != "anna@example.com" {
		t.Fatalf("19 repeated reads are told as %+v", *trail)
	}
	read(anna, "192.0.2.1")
	read(anna, "192.0.2.1")
	if len(*trail) != 3 {
		t.Fatalf("reads after the end: %+v", *trail)
	}
}

// While the database takes no writes, each read waits in the queue by itself, where it outlives the process. A count would
// not. And a record that repeats may follow says so.
func TestReadsAreNotCountedWhileTheyHaveToWait(t *testing.T) {
	s, trail, refuses, ask := auditedReads(t)
	anna := auth.Principal{TenantID: "t", UserID: "u-anna", Email: "anna@example.com"}
	read := func() int { return ask(http.MethodGet, "/v1/incidents", auditFacetSensitiveRead, anna, "192.0.2.1") }
	*refuses = readOnlyRefusal()
	for i := range 3 {
		if read() != 1 || s.deferredAudit.pending() != i+1 {
			t.Fatalf("read %d: %d wait", i+1, s.deferredAudit.pending())
		}
	}
	for ev, ok := s.deferredAudit.first(); ok; ev, ok = s.deferredAudit.first() {
		if ev.data["repeats_counted_until"] != nil {
			t.Errorf("a record that waits says that repeats are counted: %+v", ev.data)
		}
		s.deferredAudit.removeFirst()
	}
	*refuses = nil
	for range 3 {
		read()
	}
	if len(*trail) != 1 || (*trail)[0].until == nil {
		t.Fatalf("after the database is back: %+v", *trail)
	}
}

// Nobody reads what cannot be recorded, and a count that could not be written is not lost.
func TestARepeatedReadIsNotLostWhenTheTrailCannotBeWritten(t *testing.T) {
	s, trail, refuses, ask := auditedReads(t)
	anna := auth.Principal{TenantID: "t", UserID: "u-anna", Email: "anna@example.com"}
	// answered says how many of n reads got an answer.
	answered := func(n int) (got int) {
		for range n {
			got += ask(http.MethodGet, "/v1/incidents", auditFacetSensitiveRead, anna, "192.0.2.1")
		}
		return got
	}
	*refuses = errors.New("the database is away")
	if answered(2) != 0 || len(*trail) != 0 {
		t.Fatal("a read was answered without a record")
	}
	*refuses = nil
	if answered(3) != 3 || len(*trail) != 1 {
		t.Fatalf("after it is back: %+v", *trail)
	}
	*refuses = errors.New("the database is away")
	s.closeReadRuns(t.Context(), true)
	*refuses = nil
	s.closeReadRuns(t.Context(), true)
	if len(*trail) != 2 || (*trail)[1].since != 2 {
		t.Fatalf("the count that was written later: %+v", *trail)
	}
}

func TestAReadIsRecordedAgainWhenItsWindowIsOver(t *testing.T) {
	var reads repeatedReads
	start := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	want := func(key string, after time.Duration, since int, counted bool) {
		t.Helper()
		if gotSince, gotCounted := reads.count(key, start.Add(after)); gotSince != since || gotCounted != counted {
			t.Fatalf("%s after %s: %d and %v, want %d and %v", key, after, gotSince, gotCounted, since, counted)
		}
	}
	want("page", 0, 0, false)
	reads.recorded("page", readRun{began: start, window: readWindow})
	reads.recorded("screen", readRun{began: start, window: screenReadWindow})
	for i := range 19 {
		want("page", time.Duration(i+1)*30*time.Second, 0, true)
		want("screen", time.Duration(i+1)*30*time.Second, 0, true)
	}
	want("screen", 59*time.Minute, 0, true)
	want("page", readWindow, 19, false) // the record of this one tells of the 19
	reads.notRecorded("page", 19)       // it could not be written
	want("page", readWindow+time.Second, 19, false)
	reads.recorded("page", readRun{began: start.Add(readWindow), window: readWindow})
	want("page", readWindow+time.Minute, 0, true)
	if over := reads.over(start.Add(time.Hour), false); len(over) != 2 || over["page"].more != 1 || over["screen"].more != 20 || len(reads.runs) != 0 {
		t.Fatalf("over after an hour: %+v, left %d", over, len(reads.runs))
	}
	// So many different readers are counted by themselves, and the server does not remember them all.
	for i := range maxReadRuns + 10 {
		reads.recorded(string(rune(i+1)), readRun{began: start, window: readWindow})
	}
	if len(reads.runs) != maxReadRuns {
		t.Fatalf("%d runs are remembered", len(reads.runs))
	}
}
