// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package outage

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/opendata"
)

// KindOutage classifies outage feeds in the shared open-data provenance model.
const KindOutage opendata.Kind = "outage"

// Feed is one public outage-signal source (the open-data side of the
// collective view). Fetch returns events starting after since; a failure
// returns an error and the refresher keeps the source's last-good events
// (graceful degradation — guardrail 10).
type Feed interface {
	Descriptor() opendata.Descriptor
	Fetch(ctx context.Context, since time.Time) ([]Event, error)
}

// Public outage-feed endpoints. Fetched over hardened TLS (certificate
// validation on — guardrail 12); bodies are untrusted input, decoded
// defensively with a size cap.
const (
	urlIODA  = "https://api.ioda.inetintel.cc.gatech.edu/v2/outages/events"
	urlRadar = "https://api.cloudflare.com/client/v4/radar/annotations/outages"

	maxFeedBody = 8 << 20 // generous for both feeds' JSON
)

func defaultClient() opendata.Doer { return crypto.HardenedHTTPClient(20 * time.Second) }

// FeedNames lists the built-in outage feeds.
func FeedNames() []string { return []string{"ioda", "cloudflare_radar"} }

// NewFeeds builds the named feeds (empty names = all built-ins). The
// Cloudflare Radar API requires a token; without one the radar feed is
// omitted (the caller logs it — degraded honestly, not silently). client nil
// = the hardened-TLS default. When mirror is enabled, each feed loads from the
// operator's mirror (file:// or an operator-hosted URL) instead of its public
// API, so outage feeds load air-gapped with no outbound call
// (docs/guardrails.md G7-2); a disabled (zero-value) mirror leaves behavior
// unchanged.
func NewFeeds(names []string, radarToken string, client opendata.Doer, mirror opendata.Mirror) []Feed {
	if len(names) == 0 {
		names = FeedNames()
	}
	doer := mirror.Client(client)
	var out []Feed
	for _, n := range names {
		switch strings.ToLower(strings.TrimSpace(n)) {
		case "ioda":
			f := NewIODA(doer).(*ioda)
			f.base = mirror.Resolve("ioda", urlIODA)
			out = append(out, f)
		case "cloudflare_radar", "cloudflare-radar", "radar":
			if radarToken != "" || mirror.Enabled() {
				// An operator mirror serves cached data without Cloudflare's
				// credential. Never forward that bearer to the mirror (G7-6).
				token := radarToken
				if mirror.Enabled() {
					token = ""
				}
				f := NewRadar(token, doer).(*radar)
				f.base = mirror.Resolve("cloudflare_radar", urlRadar)
				out = append(out, f)
			}
		}
	}
	return out
}

// --- IODA (Internet Outage Detection and Analysis, Georgia Tech) ---

// ioda adapts the IODA v2 outage-events API. Events carry an entity (asn /
// country / region), a start + duration, and a per-datasource score.
type ioda struct {
	client opendata.Doer
	base   string
}

// NewIODA builds the IODA feed adapter.
func NewIODA(client opendata.Doer) Feed {
	if client == nil {
		client = defaultClient()
	}
	return &ioda{client: client, base: urlIODA}
}

func (f *ioda) Descriptor() opendata.Descriptor {
	return opendata.Descriptor{
		Name: "ioda", Kind: KindOutage, Cadence: 10 * time.Minute,
		AUP: opendata.AUP{
			License:       "Georgia Tech Research Corporation data copyright notice (all rights reserved)",
			URL:           "https://raw.githubusercontent.com/InetIntel/ioda-api/main/src/Response/Envelope.php",
			Attribution:   "IODA, Georgia Institute of Technology",
			CommercialUse: opendata.CommercialUnknown,
		},
	}
}

// iodaEvent mirrors one event of the v2 API, decoded defensively. The API names a place in
// location ("asn/64500", "country/BR"); a mirror may hold an entity object instead.
type iodaEvent struct {
	Entity struct {
		Type string `json:"type"`
		Code string `json:"code"`
		Name string `json:"name"`
	} `json:"entity"`
	Location     string  `json:"location"`
	LocationName string  `json:"location_name"`
	Start        int64   `json:"start"`    // unix seconds
	Duration     int64   `json:"duration"` // seconds, up to the newest measurement while it lasts
	Score        float64 `json:"score"`
	Datasource   string  `json:"datasource"`
}

// iodaPage is how many events one request asks for, the newest first. Two busy days hold
// about two thousand events of single networks.
const iodaPage = 2000

func (f *ioda) Fetch(ctx context.Context, since time.Time) ([]Event, error) {
	until := time.Now()
	var out []Event
	seen := map[string]bool{}
	// Regions, and the part of a network in one country, are left out: no address can be
	// placed in them, and the country and the whole network are listed anyway.
	for _, kind := range []string{"country", "asn"} {
		events, err := f.ask(ctx, kind, since, until)
		if err != nil {
			return nil, err
		}
		for _, ev := range events {
			e, ok := f.normalize(ev, until)
			if !ok || seen[e.ID] { // malformed, or a mirror that answers both requests alike
				continue
			}
			seen[e.ID] = true
			out = append(out, e)
		}
	}
	return out, nil
}

func (f *ioda) ask(ctx context.Context, kind string, since, until time.Time) ([]iodaEvent, error) {
	q := url.Values{
		"entityType": {kind},
		"from":       {strconv.FormatInt(since.Unix(), 10)},
		"until":      {strconv.FormatInt(until.Unix(), 10)},
		"orderBy":    {"time/desc"}, // the default order begins with the oldest and never gets to today
		"limit":      {strconv.Itoa(iodaPage)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.base+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("outage ioda: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("outage ioda: status %d", resp.StatusCode)
	}
	var body struct {
		Data []iodaEvent `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxFeedBody)).Decode(&body); err != nil {
		return nil, fmt.Errorf("outage ioda: decode: %w", err)
	}
	return body.Data, nil
}

func (f *ioda) normalize(ev iodaEvent, until time.Time) (Event, bool) {
	typ, code, name := ev.Entity.Type, ev.Entity.Code, ev.Entity.Name
	if code == "" {
		code, name = ev.Location, ev.LocationName
		if kind, rest, found := strings.Cut(code, "/"); found {
			typ, code = kind, rest
		}
	}
	scope, ok := iodaScope(typ, code, name)
	if !ok || ev.Start <= 0 {
		return Event{}, false
	}
	start := time.Unix(ev.Start, 0).UTC()
	length := time.Duration(ev.Duration) * time.Second
	var end time.Time
	if over := start.Add(length); length > 0 && over.Before(until.Add(-iodaDelay)) {
		end = over
	}
	severity, confidence, summary := iodaMeasure(ev.Datasource, ev.Score, length)
	return Event{
		ID:         fmt.Sprintf("ioda:%s:%s:%d", ev.Datasource, scope.Key(), ev.Start),
		Source:     "ioda",
		Scope:      scope,
		Severity:   severity,
		Confidence: confidence,
		Title:      "Internet outage: " + scopeLabel(scope),
		Summary:    summary,
		Start:      start,
		End:        end,
		Evidence:   iodaLink(scope),
	}, true
}

// iodaDelay is how old IODA's newest measurement may be. An event that reaches it is still
// going on.
const iodaDelay = 10 * time.Minute

// iodaSignals says what was missing, for each kind of measurement.
var iodaSignals = map[string]string{
	"bgp":          "About %.0f%% of its addresses had no public route.",
	"ping-slash24": "About %.0f%% of its address blocks did not answer.",
	"merit-nt":     "About %.0f%% of the background traffic that normally comes from it was missing.",
}

// iodaMeasure reads IODA's score: the share of the normal signal that was missing, in percent,
// times the minutes it lasted. A mirror may give a score without a length, which only says that
// more is worse.
func iodaMeasure(signal string, score float64, length time.Duration) (severity string, confidence float64, summary string) {
	if length < time.Minute {
		severity = "info"
		switch {
		case score >= 500:
			severity = "critical"
		case score >= 50:
			severity = "warning"
		}
		return severity, minF(1, score/iodaScoreSaturation), fmt.Sprintf("IODA %s signal, score %.0f", signal, score)
	}
	missing := minF(100, score/length.Minutes())
	severity = "info"
	switch {
	case missing >= 50 && signal != "merit-nt": // silence in the background traffic is a weak sign
		severity = "critical"
	case missing >= 20:
		severity = "warning"
	}
	text, known := iodaSignals[signal]
	if !known {
		text = "About %.0f%% of its normal " + strings.ReplaceAll(signal, "%", "") + " signal was missing."
	}
	return severity, missing / 100, fmt.Sprintf(text, missing)
}

// iodaScoreSaturation maps a score without a length onto 0..1 confidence.
const iodaScoreSaturation = 200.0

func iodaScope(typ, code, name string) (Scope, bool) {
	if code == "" {
		return Scope{}, false
	}
	switch strings.ToLower(typ) {
	case "asn":
		scope := Scope{Kind: ScopeASN, Code: asCode(code), Name: name}
		// "AS64500 (EXAMPLE-NET)" names the network and repeats its number.
		if inner, found := strings.CutPrefix(name, scope.Code); found {
			scope.Name = strings.TrimSuffix(strings.TrimPrefix(inner, " ("), ")")
		}
		return scope, true
	case "country":
		return Scope{Kind: ScopeCountry, Code: strings.ToUpper(code), Name: name}, true
	case "region", "county", "continent":
		return Scope{Kind: ScopeRegion, Code: code, Name: name}, true
	case "geoasn":
		return Scope{}, false // a network within one country: the whole network is listed too
	case "":
		// Flat location field: "AS174" or a country code.
		if strings.HasPrefix(strings.ToUpper(code), "AS") {
			return Scope{Kind: ScopeASN, Code: strings.ToUpper(code), Name: name}, true
		}
		if len(code) == 2 {
			return Scope{Kind: ScopeCountry, Code: strings.ToUpper(code), Name: name}, true
		}
		return Scope{Kind: ScopeUnknown, Code: code, Name: name}, true
	default:
		return Scope{Kind: ScopeUnknown, Code: code, Name: name}, true
	}
}

func iodaLink(s Scope) string {
	switch s.Kind {
	case ScopeASN:
		return "https://ioda.inetintel.cc.gatech.edu/asn/" + strings.TrimPrefix(s.Code, "AS")
	case ScopeCountry:
		return "https://ioda.inetintel.cc.gatech.edu/country/" + s.Code
	default:
		return "https://ioda.inetintel.cc.gatech.edu/"
	}
}

// --- Cloudflare Radar outage annotations ---

// radar adapts the Cloudflare Radar outage-annotations API (token required).
type radar struct {
	client opendata.Doer
	base   string
	token  string
}

// NewRadar builds the Radar feed adapter.
func NewRadar(token string, client opendata.Doer) Feed {
	if client == nil {
		client = defaultClient()
	}
	return &radar{client: client, base: urlRadar, token: token}
}

func (f *radar) Descriptor() opendata.Descriptor {
	return opendata.Descriptor{
		Name: "cloudflare_radar", Kind: KindOutage, Cadence: 10 * time.Minute,
		AUP: opendata.AUP{
			License:       "CC BY-NC 4.0 (non-commercial)",
			URL:           "https://radar.cloudflare.com/about",
			Attribution:   "Cloudflare Radar",
			CommercialUse: opendata.CommercialRestricted,
		},
	}
}

// radarAnnotation mirrors the Radar outage-annotation shape (decoded
// defensively; unknown fields ignored).
type radarAnnotation struct {
	ID               string   `json:"id"`
	DataSource       string   `json:"dataSource"`
	Description      string   `json:"description"`
	StartDate        string   `json:"startDate"`
	EndDate          string   `json:"endDate"`
	Locations        []string `json:"locations"`
	LocationsDetails []struct {
		Code string `json:"code"`
		Name string `json:"name"`
	} `json:"locationsDetails"`
	ASNs        []json.Number `json:"asns"`
	ASNsDetails []struct {
		ASN  string `json:"asn"`
		Name string `json:"name"`
	} `json:"asnsDetails"`
	Outage struct {
		OutageCause string `json:"outageCause"`
		OutageType  string `json:"outageType"`
	} `json:"outage"`
}

func (f *radar) Fetch(ctx context.Context, since time.Time) ([]Event, error) {
	q := url.Values{}
	q.Set("dateRange", radarRange(time.Since(since)))
	q.Set("limit", "100")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.base+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if f.token != "" {
		req.Header.Set("Authorization", "Bearer "+f.token)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("outage radar: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("outage radar: status %d", resp.StatusCode)
	}
	var body struct {
		Success bool `json:"success"`
		Result  struct {
			Annotations []radarAnnotation `json:"annotations"`
		} `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxFeedBody)).Decode(&body); err != nil {
		return nil, fmt.Errorf("outage radar: decode: %w", err)
	}
	if !body.Success {
		return nil, fmt.Errorf("outage radar: api reported failure")
	}
	var out []Event
	for _, a := range body.Result.Annotations {
		out = append(out, f.normalize(a)...)
	}
	return out, nil
}

// maxScopesPerAnnotation caps the per-scope expansion of one annotation.
const maxScopesPerAnnotation = 8

// normalize expands one annotation into per-scope events (an annotation may
// name several ASNs + countries; correlation joins on scope).
func (f *radar) normalize(a radarAnnotation) []Event {
	if a.ID == "" {
		return nil
	}
	start, err := time.Parse(time.RFC3339, a.StartDate)
	if err != nil {
		return nil
	}
	var end time.Time
	if a.EndDate != "" {
		if t, err := time.Parse(time.RFC3339, a.EndDate); err == nil {
			end = t
		}
	}
	scopes := radarScopes(a)
	if len(scopes) == 0 {
		return nil
	}
	sev := "warning"
	if strings.EqualFold(a.Outage.OutageType, "NATIONWIDE") {
		sev = "critical"
	}
	summary := a.Description
	if a.Outage.OutageCause != "" {
		summary = strings.TrimSpace(summary + " (cause: " + strings.ToLower(a.Outage.OutageCause) + ")")
	}
	var out []Event
	for _, s := range scopes {
		out = append(out, Event{
			ID:         "cloudflare_radar:" + a.ID + ":" + s.Key(),
			Source:     "cloudflare_radar",
			Scope:      s,
			Severity:   sev,
			Confidence: 0.9, // Radar annotations are curated — documented heuristic
			Title:      fmt.Sprintf("Internet outage: %s", scopeLabel(s)),
			Summary:    summary,
			Start:      start.UTC(),
			End:        end,
			Evidence:   "https://radar.cloudflare.com/outage-center",
		})
	}
	return out
}

func radarScopes(a radarAnnotation) []Scope {
	var out []Scope
	add := func(s Scope) {
		if len(out) < maxScopesPerAnnotation {
			out = append(out, s)
		}
	}
	asnName := map[string]string{}
	for _, d := range a.ASNsDetails {
		asnName[d.ASN] = d.Name
	}
	for _, n := range a.ASNs {
		code := n.String()
		add(Scope{Kind: ScopeASN, Code: asCode(code), Name: asnName[code]})
	}
	locName := map[string]string{}
	for _, d := range a.LocationsDetails {
		locName[d.Code] = d.Name
	}
	for _, l := range a.Locations {
		add(Scope{Kind: ScopeCountry, Code: strings.ToUpper(l), Name: locName[l]})
	}
	return out
}

// radarRange maps the retention lookback onto Radar's dateRange parameter.
func radarRange(d time.Duration) string {
	switch {
	case d <= 24*time.Hour:
		return "1d"
	case d <= 48*time.Hour:
		return "2d"
	case d <= 7*24*time.Hour:
		return "7d"
	default:
		return "14d"
	}
}

// --- shared helpers ---

func asCode(code string) string {
	c := strings.ToUpper(strings.TrimSpace(code))
	if !strings.HasPrefix(c, "AS") {
		c = "AS" + c
	}
	return c
}

func scopeLabel(s Scope) string {
	if s.Name != "" {
		return fmt.Sprintf("%s (%s)", s.Name, s.Code)
	}
	return s.Code
}

func minF(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
