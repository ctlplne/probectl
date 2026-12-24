// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package outage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/opendata"
)

// fakeDoer serves canned responses per URL substring and records requests.
type fakeDoer struct {
	responses map[string]fakeResp // URL substring → response
	requests  []*http.Request
}

type fakeResp struct {
	status int
	body   string
	err    error
}

func (f *fakeDoer) Do(req *http.Request) (*http.Response, error) {
	f.requests = append(f.requests, req)
	for sub, r := range f.responses {
		if strings.Contains(req.URL.String(), sub) {
			if r.err != nil {
				return nil, r.err
			}
			return &http.Response{StatusCode: r.status, Body: io.NopCloser(strings.NewReader(r.body))}, nil
		}
	}
	return nil, errors.New("fakeDoer: no canned response")
}

// Recorded-fixture style payloads (shape per the public APIs; values synthetic).
const iodaFixture = `{"data": [
  {"entity": {"type": "asn", "code": "174", "name": "Cogent"}, "start": 1780660800, "duration": 0, "score": 620, "datasource": "bgp"},
  {"entity": {"type": "country", "code": "br", "name": "Brazil"}, "start": 1780660800, "duration": 1800, "score": 900, "datasource": "ping-slash24"},
  {"location": "AS3356", "location_name": "Lumen", "start": 1780660800, "duration": 0, "score": 20, "datasource": "bgp"},
  {"entity": {"type": "asn", "code": "999"}, "start": 0, "duration": 0, "score": 50, "datasource": "bgp"},
  {"start": 1780660800, "score": 10, "datasource": "bgp"}
]}`

const radarFixture = `{"success": true, "result": {"annotations": [
  {"id": "ann-1", "dataSource": "ALL", "description": "Nationwide outage in Testland",
   "startDate": "2026-06-05T10:00:00Z", "endDate": "",
   "locations": ["TL"], "locationsDetails": [{"code": "TL", "name": "Testland"}],
   "asns": [64500], "asnsDetails": [{"asn": "64500", "name": "Testland Telecom"}],
   "eventType": "OUTAGE", "outage": {"outageCause": "POWER_OUTAGE", "outageType": "NATIONWIDE"}},
  {"id": "", "startDate": "2026-06-05T10:00:00Z"},
  {"id": "ann-3", "startDate": "not-a-date"}
]}}`

func TestIODAFetchNormalizes(t *testing.T) {
	doer := &fakeDoer{responses: map[string]fakeResp{"ioda": {status: 200, body: iodaFixture}}}
	f := NewIODA(doer)
	events, err := f.Fetch(context.Background(), time.Now().Add(-2*time.Hour))
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("want 3 normalized events (2 malformed skipped), got %d: %+v", len(events), events)
	}

	asn := events[0]
	if asn.Scope.Kind != ScopeASN || asn.Scope.Code != "AS174" || asn.Scope.Name != "Cogent" {
		t.Errorf("asn scope wrong: %+v", asn.Scope)
	}
	if asn.Severity != "critical" || asn.Confidence != 1 {
		t.Errorf("score 620 must map critical/1.0, got %s/%.2f", asn.Severity, asn.Confidence)
	}
	if !asn.End.IsZero() {
		t.Error("duration 0 must be ongoing")
	}
	if !strings.Contains(asn.Evidence, "/asn/174") {
		t.Errorf("evidence deep link wrong: %s", asn.Evidence)
	}

	country := events[1]
	if country.Scope.Kind != ScopeCountry || country.Scope.Code != "BR" {
		t.Errorf("country scope wrong: %+v", country.Scope)
	}
	if country.Severity != "warning" || country.End.IsZero() {
		t.Errorf("30%% for half an hour must map warning/ended, got %s end=%v", country.Severity, country.End)
	}

	flat := events[2]
	if flat.Scope.Kind != ScopeASN || flat.Scope.Code != "AS3356" || flat.Severity != "info" {
		t.Errorf("flat-location item wrong: %+v", flat)
	}
}

// iodaAnswers stands in for the service: it answers what it is asked for, in the shape that
// the service has. The events are made up.
type iodaAnswers struct {
	events map[string]string // entity type → events
	asked  []url.Values
}

func (f *iodaAnswers) Do(req *http.Request) (*http.Response, error) {
	q := req.URL.Query()
	f.asked = append(f.asked, q)
	body := `{"type":"outages.events","error":null,"data":[` + f.events[q.Get("entityType")] + `]}`
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestIODAReadsWhatTheServiceSends(t *testing.T) {
	now := time.Now()
	event := func(place, name, signal string, began, length time.Duration, missing float64) string {
		return fmt.Sprintf(`{"location":%q,"start":%d,"duration":%d,"uncertainty":null,"method":"median","datasource":%q,"status":0,"fraction":null,"score":%f,"location_name":%q,"overlaps_window":true}`,
			place, now.Add(-began).Unix(), int(length.Seconds()), signal, missing*length.Minutes(), name)
	}
	service := &iodaAnswers{events: map[string]string{
		"asn": strings.Join([]string{
			event("asn/64500", "AS64500 (EXAMPLE-NET)", "bgp", time.Hour, time.Hour+3*time.Minute, 82), // up to the newest measurement
			event("asn/64501", "AS64501 (SMALL-NET)", "ping-slash24", 2*time.Hour, time.Hour, 28),
			event("asn/64502", "AS64502", "merit-nt", 5*time.Hour, 15*time.Minute, 97),
		}, ","),
		"country": event("country/BR", "Brazil", "bgp", 30*time.Minute, 30*time.Minute, 51),
	}}
	events, err := NewIODA(service).Fetch(t.Context(), now.Add(-48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range events {
		got = append(got, fmt.Sprintf("%s %s %.2f ongoing=%t: %s", scopeLabel(e.Scope), e.Severity, e.Confidence, e.Ongoing(now), e.Summary))
	}
	want := []string{
		"Brazil (BR) critical 0.51 ongoing=true: About 51% of its addresses had no public route.",
		"EXAMPLE-NET (AS64500) critical 0.82 ongoing=true: About 82% of its addresses had no public route.",
		"SMALL-NET (AS64501) warning 0.28 ongoing=false: About 28% of its address blocks did not answer.",
		"AS64502 warning 0.97 ongoing=false: About 97% of the background traffic that normally comes from it was missing.",
	}
	if !slices.Equal(got, want) {
		t.Errorf("read:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, q := range service.asked {
		// Without this order the service begins with the oldest events of the last weeks.
		if q.Get("orderBy") != "time/desc" || q.Get("limit") == "" || q.Get("from") == "" || q.Get("until") == "" {
			t.Errorf("asked for %v", q)
		}
	}

	// Places that no address can be put in are left out, also when a mirror holds them.
	service.events = map[string]string{
		"asn":     event("geoasn/64500-BR", "EXAMPLE-NET -- Brazil", "bgp", time.Hour, time.Hour, 82),
		"country": event("asn/64500", "AS64500 (EXAMPLE-NET)", "bgp", time.Hour, time.Hour, 82),
	}
	service.events["asn"] += "," + service.events["country"]
	if events, err := NewIODA(service).Fetch(t.Context(), now.Add(-48*time.Hour)); err != nil || len(events) != 1 {
		t.Errorf("a mirror's answer gave %d events (%v), want the one network once", len(events), err)
	}
}

func TestIODAFetchErrors(t *testing.T) {
	for name, resp := range map[string]fakeResp{
		"non-200":   {status: 503, body: "busy"},
		"bad json":  {status: 200, body: "<html>"},
		"transport": {err: errors.New("timeout")},
	} {
		doer := &fakeDoer{responses: map[string]fakeResp{"ioda": resp}}
		if _, err := NewIODA(doer).Fetch(context.Background(), time.Now()); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestRadarFetchExpandsScopesAndAuthenticates(t *testing.T) {
	doer := &fakeDoer{responses: map[string]fakeResp{"radar": {status: 200, body: radarFixture}}}
	f := NewRadar("tok-123", doer)
	events, err := f.Fetch(context.Background(), time.Now().Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	// ann-1 expands per scope: AS64500 + TL; malformed annotations skipped.
	if len(events) != 2 {
		t.Fatalf("want 2 expanded events, got %d: %+v", len(events), events)
	}
	if events[0].Scope.Code != "AS64500" || events[0].Scope.Name != "Testland Telecom" {
		t.Errorf("asn expansion wrong: %+v", events[0].Scope)
	}
	if events[1].Scope.Code != "TL" || events[1].Scope.Kind != ScopeCountry {
		t.Errorf("country expansion wrong: %+v", events[1].Scope)
	}
	for _, e := range events {
		if e.Severity != "critical" {
			t.Errorf("NATIONWIDE must be critical, got %s", e.Severity)
		}
		if !strings.Contains(e.Summary, "power_outage") {
			t.Errorf("cause must ride the summary: %q", e.Summary)
		}
		if !e.Ongoing(time.Now()) {
			t.Error("empty endDate must be ongoing")
		}
	}
	if auth := doer.requests[0].Header.Get("Authorization"); auth != "Bearer tok-123" {
		t.Errorf("radar must send the bearer token, got %q", auth)
	}
}

func TestRadarFetchAPIFailure(t *testing.T) {
	doer := &fakeDoer{responses: map[string]fakeResp{"radar": {status: 200, body: `{"success": false}`}}}
	if _, err := NewRadar("tok", doer).Fetch(context.Background(), time.Now()); err == nil {
		t.Fatal("success=false must be an error")
	}
}

// RTP-14: a file:// mirror lets outage feeds load fully offline — the feed is
// read from the local filesystem and the network client is never reached
// (air-gap — docs/guardrails.md G7-2).
func TestFeedsLoadFromFileMirror(t *testing.T) {
	dir := t.TempDir()
	// Operator mirrors the feed under its source name.
	if err := os.WriteFile(filepath.Join(dir, "ioda"), []byte(iodaFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	// A net Doer with no canned responses: any outbound call errors AND is
	// recorded, so reaching it fails the air-gap assertion.
	blocked := &fakeDoer{}
	feeds := NewFeeds([]string{"ioda"}, "", blocked, opendata.NewMirror("file://"+dir))
	if len(feeds) != 1 {
		t.Fatalf("built %d feeds, want 1", len(feeds))
	}
	evs, err := feeds[0].Fetch(context.Background(), time.Now().Add(-2*time.Hour))
	if err != nil {
		t.Fatalf("fetch from the file mirror: %v", err)
	}
	if len(evs) != 3 {
		t.Fatalf("parsed %d events from the file mirror, want 3", len(evs))
	}
	if len(blocked.requests) != 0 {
		t.Fatalf("air-gap violated: %d outbound request(s) made", len(blocked.requests))
	}
}

func TestNewFeedsOmitsRadarWithoutToken(t *testing.T) {
	feeds := NewFeeds(nil, "", &fakeDoer{}, opendata.Mirror{})
	if len(feeds) != 1 || feeds[0].Descriptor().Name != "ioda" {
		t.Fatalf("without a token only ioda should build, got %d feeds", len(feeds))
	}
	feeds = NewFeeds(nil, "tok", &fakeDoer{}, opendata.Mirror{})
	if len(feeds) != 2 {
		t.Fatalf("with a token both feeds should build, got %d", len(feeds))
	}
	// AUP provenance is tracked per feed (MSP-resale honesty).
	ioda := feeds[0].Descriptor().AUP
	if ioda.CommercialUse != opendata.CommercialUnknown || !strings.Contains(ioda.License, "all rights reserved") || !strings.Contains(ioda.URL, "/ioda-api/main/src/Response/Envelope.php") {
		t.Errorf("IODA must cite the data copyright notice and leave commercial permission unconfirmed: %+v", ioda)
	}
	radar := feeds[1].Descriptor()
	if radar.AUP.CommercialUse != "restricted" {
		t.Errorf("radar CC BY-NC must be restricted, got %s", radar.AUP.CommercialUse)
	}
}

// A mirror serves the same public data without being Cloudflare. Never forward
// Cloudflare's API bearer to an operator mirror (docs/guardrails.md G7-6).
func TestRadarMirrorDoesNotReceiveCloudflareBearer(t *testing.T) {
	doer := &fakeDoer{responses: map[string]fakeResp{"cloudflare_radar": {status: http.StatusOK, body: radarFixture}}}
	mirror := opendata.NewMirror("https://mirror.example/feeds")
	feeds := NewFeeds([]string{"cloudflare_radar"}, "cloudflare-secret", doer, mirror)
	if len(feeds) != 1 {
		t.Fatalf("mirrored radar feed missing: %d", len(feeds))
	}
	if _, err := feeds[0].Fetch(context.Background(), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(doer.requests) != 1 || doer.requests[0].Header.Get("Authorization") != "" {
		t.Fatalf("mirrored radar request forwarded cloudflare bearer: %#v", doer.requests)
	}
	withoutToken := NewFeeds([]string{"cloudflare_radar"}, "", doer, mirror)
	if len(withoutToken) != 1 {
		t.Fatal("mirror should not require the canonical endpoint's API token")
	}
	if _, err := withoutToken[0].Fetch(context.Background(), time.Now().Add(-time.Hour)); err != nil {
		t.Fatalf("mirrored radar without canonical token: %v", err)
	}
	if len(doer.requests) != 2 || doer.requests[1].Header.Get("Authorization") != "" {
		t.Fatal("tokenless mirrored radar request carried authorization")
	}
}

func TestRefresherKeepsLastGoodAndReportsHealth(t *testing.T) {
	doer := &fakeDoer{responses: map[string]fakeResp{"ioda": {status: 200, body: iodaFixture}}}
	store := NewStore(0)
	// Pin the store clock to the recorded fixture's epoch (iodaFixture uses
	// start=1780660800) so the 48h retention window deterministically covers all
	// three normalized events. Without this, the one *ended* event (BR, duration
	// 1800) ages out of the window as the wall clock advances past the fixture
	// date — a moving-real-time-fixture flake, not a code defect.
	fixtureNow := time.Unix(1780660800, 0).Add(time.Hour)
	store.clock = func() time.Time { return fixtureNow }
	r := NewRefresher(store, []Feed{NewIODA(doer)}, time.Minute, 48*time.Hour, slog.Default())

	r.Refresh(context.Background())
	if got := len(store.All()); got != 3 {
		t.Fatalf("first refresh: want 3 events, got %d", got)
	}
	h := r.Health()
	if len(h) != 1 || h[0].Status != "ok" || h[0].Events != 3 {
		t.Fatalf("health after success wrong: %+v", h)
	}
	if h[0].Attribution == "" || h[0].License == "" {
		t.Error("health must carry AUP provenance")
	}

	// Feed dies: last-good stays, health says failed.
	doer.responses["ioda"] = fakeResp{err: errors.New("rate limited")}
	r.Refresh(context.Background())
	if got := len(store.All()); got != 3 {
		t.Fatalf("failed refresh must keep last-good, got %d", got)
	}
	h = r.Health()
	if h[0].Status != "failed" || !strings.Contains(h[0].LastError, "rate limited") {
		t.Fatalf("health after failure wrong: %+v", h)
	}
}

func TestRadarRangeMapping(t *testing.T) {
	for d, want := range map[time.Duration]string{
		12 * time.Hour:  "1d",
		48 * time.Hour:  "2d",
		96 * time.Hour:  "7d",
		300 * time.Hour: "14d",
	} {
		if got := radarRange(d); got != want {
			t.Errorf("radarRange(%v) = %s want %s", d, got, want)
		}
	}
}

// A feed that has never answered has no last success, and the year 1 is no way to say so.
func TestAFeedThatNeverAnsweredHasNoLastSuccess(t *testing.T) {
	r := NewRefresher(NewStore(0), []Feed{NewIODA(nil)}, time.Minute, 48*time.Hour, slog.Default())
	body, err := json.Marshal(r.Health())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"status":"pending"`) || strings.Contains(string(body), "last_success") || strings.Contains(string(body), "0001-01-01") {
		t.Fatalf("a feed that was never read: %s", body)
	}
}
