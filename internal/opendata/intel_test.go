// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	sha1Hex = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0" // 40 hex
	ja3Hex  = "0123456789abcdef0123456789abcdef"         // 32 hex (md5)
)

// --- per-feed parser fixtures (the body is untrusted input; comments/blanks are skipped) ---

func TestFeedParsers(t *testing.T) {
	tests := []struct {
		name  string
		parse func(string) (IOC, bool)
		body  string
		want  []IOC
	}{
		{
			name:  "spamhaus_drop",
			parse: spamhausParse,
			body:  "; comment\n198.51.100.0/24 ; SBL123\n\n203.0.113.0/24 ; SBL456\nnotacidr ; x\n",
			want: []IOC{
				{Type: IOCTypeCIDR, Value: "198.51.100.0/24", Source: "spamhaus_drop", Category: CategorySpam, Confidence: 90, License: "Spamhaus DROP"},
				{Type: IOCTypeCIDR, Value: "203.0.113.0/24", Source: "spamhaus_drop", Category: CategorySpam, Confidence: 90, License: "Spamhaus DROP"},
			},
		},
		{
			name:  "feodo_tracker",
			parse: feodoParse,
			body:  "# Feodo Tracker\n192.0.2.10\n192.0.2.11\nbad line with spaces\n",
			want: []IOC{
				{Type: IOCTypeIP, Value: "192.0.2.10", Source: "feodo_tracker", Category: CategoryBotnetC2, Confidence: 90, License: "abuse.ch CC0"},
				{Type: IOCTypeIP, Value: "192.0.2.11", Source: "feodo_tracker", Category: CategoryBotnetC2, Confidence: 90, License: "abuse.ch CC0"},
			},
		},
		{
			name:  "sslbl_cert",
			parse: sslblCertParse,
			body:  "# Firstseen,SHA1,Listingreason\n2024-01-01 00:00:00," + sha1Hex + ",Dridex C&C\nshorthash,x,y\n",
			want: []IOC{
				{Type: IOCTypeCertSHA1, Value: sha1Hex, Source: "sslbl", Category: "Dridex C&C", Confidence: 95, License: "abuse.ch CC0"},
			},
		},
		{
			name:  "sslbl_ja3",
			parse: sslblJA3Parse,
			body:  "# ja3_md5,Firstseen,Lastseen,Listingreason\n" + ja3Hex + ",2024-01-01 00:00:00,2024-01-02 00:00:00,Malware JA3\n",
			want: []IOC{
				{Type: IOCTypeJA3, Value: ja3Hex, Source: "sslbl_ja3", Category: "Malware JA3", Confidence: 85, License: "abuse.ch CC0"},
			},
		},
		{
			name:  "urlhaus",
			parse: urlhausParse,
			body:  "# id,dateadded,url,...\n\"123\",\"2024-01-01 00:00:00\",\"http://evil.example/x.exe\",\"online\",\"malware\",\"tag\",\"link\",\"rep\"\n\"124\",\"2024-01-01\",\"notaurl\",\"online\"\n",
			want: []IOC{
				{Type: IOCTypeURL, Value: "http://evil.example/x.exe", Source: "urlhaus", Category: CategoryMalware, Confidence: 85, License: "URLhaus community API fair-use"},
			},
		},
		{
			name:  "tor_exit",
			parse: torParse,
			body:  "192.0.2.50\n2001:db8::1\n",
			want: []IOC{
				{Type: IOCTypeIP, Value: "192.0.2.50", Source: "tor_exit", Category: CategoryTorExit, Confidence: 50, License: "Tor Project bulk exit list"},
				{Type: IOCTypeIP, Value: "2001:db8::1", Source: "tor_exit", Category: CategoryTorExit, Confidence: 50, License: "Tor Project bulk exit list"},
			},
		},
		{
			name:  "firehol_level1",
			parse: fireholParse,
			body:  "# FireHOL level1\n198.51.100.0/22\n192.0.2.200\n",
			want: []IOC{
				{Type: IOCTypeCIDR, Value: "198.51.100.0/22", Source: "firehol_level1", Category: CategoryBlocklist, Confidence: 75, License: "FireHOL aggregate"},
				{Type: IOCTypeIP, Value: "192.0.2.200", Source: "firehol_level1", Category: CategoryBlocklist, Confidence: 75, License: "FireHOL aggregate"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseFeed(strings.NewReader(tc.body), tc.parse)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("parsed %d IOCs, want %d: %+v", len(got), len(tc.want), got)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("ioc[%d] = %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

// --- store scoring ---

func TestIOCStoreScoring(t *testing.T) {
	s := NewIOCStore()
	s.Load([]IOC{
		{Type: IOCTypeIP, Value: "192.0.2.10", Source: "feodo_tracker", Category: CategoryBotnetC2, Confidence: 90, License: "abuse.ch CC0"},
		{Type: IOCTypeCIDR, Value: "198.51.100.0/24", Source: "spamhaus_drop", Category: CategorySpam, Confidence: 90, License: "Spamhaus DROP"},
		{Type: IOCTypeDomain, Value: "Evil.Example.", Source: "urlhaus", Category: CategoryMalware, Confidence: 80},
		{Type: IOCTypeURL, Value: "http://evil.example/x.exe", Source: "urlhaus", Category: CategoryMalware, Confidence: 85},
		{Type: IOCTypeCertSHA1, Value: strings.ToUpper(sha1Hex), Source: "sslbl", Category: CategoryMaliciousCert, Confidence: 95, License: "abuse.ch CC0"},
		{Type: IOCTypeJA3, Value: ja3Hex, Source: "sslbl_ja3", Category: CategoryMaliciousJA3, Confidence: 85},
		{Type: IOCTypeIP, Value: "not-an-ip", Source: "feodo_tracker"}, // malformed -> skipped
	})

	if got := s.Count(); got != 6 {
		t.Fatalf("Count = %d, want 6 (malformed skipped)", got)
	}

	// exact IP
	if m := s.ScoreIP("192.0.2.10"); len(m) != 1 || m[0].Source != "feodo_tracker" || m[0].Category != CategoryBotnetC2 {
		t.Errorf("ScoreIP exact = %+v", m)
	}
	// IP inside a loaded CIDR -> match carries the CIDR as the indicator + source attribution
	m := s.ScoreIP("198.51.100.77")
	if len(m) != 1 || m[0].Indicator != "198.51.100.0/24" || m[0].Source != "spamhaus_drop" {
		t.Fatalf("ScoreIP in-CIDR = %+v", m)
	}
	// clean IP -> no match
	if m := s.ScoreIP("8.8.8.8"); len(m) != 0 {
		t.Errorf("ScoreIP clean = %+v, want none", m)
	}
	// domain is case-insensitive + trailing-dot-insensitive
	if m := s.ScoreDomain("evil.example"); len(m) != 1 || m[0].Source != "urlhaus" {
		t.Errorf("ScoreDomain = %+v", m)
	}
	// cert SHA1 stored uppercase, queried lowercase -> still matches; attribution preserved
	cm := s.ScoreCert(sha1Hex, "")
	if len(cm) != 1 || cm[0].Source != "sslbl" || cm[0].License != "abuse.ch CC0" || cm[0].Confidence != 95 {
		t.Fatalf("ScoreCert sha1 = %+v", cm)
	}
	// JA3 match
	if jm := s.ScoreCert("", ja3Hex); len(jm) != 1 || jm[0].Type != IOCTypeJA3 {
		t.Errorf("ScoreCert ja3 = %+v", jm)
	}
	// both at once
	if bm := s.ScoreCert(sha1Hex, ja3Hex); len(bm) != 2 {
		t.Errorf("ScoreCert both = %+v, want 2", bm)
	}

	// what each feed contributes (the AUP/status matrix)
	if srcs := s.sourceCounts(); len(srcs) != 5 || srcs["feodo_tracker"] != 1 {
		t.Fatalf("Sources = %+v, want 5 distinct", srcs)
	}
}

// The status of a feed counts what traffic is compared with, so that it adds up to the count of the
// security page. A list may name ranges that nobody on the internet has, which are left out.
func TestTheStatusOfAFeedCountsWhatIsWatched(t *testing.T) {
	store := NewIOCStore()
	list := &fakeDoer{fn: func(*http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, "10.0.0.0/8\n192.168.0.0/16\n1.10.16.0/20\n45.9.148.0/24\n"), nil
	}}
	r := NewIntelRefresher(store, []ThreatIntelSource{NewFireHOL(list)}, time.Hour, discardLogger())
	r.Refresh(context.Background())
	if got := r.Status()[0].IOCCount; got != 2 || got != store.Count() {
		t.Errorf("the feed counts %d, and %d are watched", got, store.Count())
	}
}

// URLhaus lists whole URLs, which no plane carries. Those that name an address
// still tell on a host that contacts it; those that name a site do not accuse
// everyone who visits that site.
func TestURLIndicatorsMatchOnlyAnAddress(t *testing.T) {
	s := NewIOCStore()
	s.Load([]IOC{
		{Type: IOCTypeURL, Value: "http://192.0.2.44:8080/bins/mirai.arm7", Source: "urlhaus", Category: CategoryMalware, Confidence: 85},
		{Type: IOCTypeURL, Value: "http://[2001:db8::44]/x", Source: "urlhaus", Category: CategoryMalware, Confidence: 85},
		{Type: IOCTypeURL, Value: "https://files.shared.example/x.exe", Source: "urlhaus", Category: CategoryMalware, Confidence: 85},
	})
	for ip, want := range map[string]int{"192.0.2.44": 1, "2001:db8::44": 1, "192.0.2.45": 0} {
		if m := s.ScoreIP(ip); len(m) != want || want == 1 && (m[0].Type != IOCTypeIP || m[0].Indicator != ip || m[0].Source != "urlhaus") {
			t.Errorf("ScoreIP(%s) = %+v, want %d match", ip, m, want)
		}
	}
	if m := s.ScoreDomain("files.shared.example"); len(m) != 0 {
		t.Errorf("a shared site is accused by one URL on it: %+v", m)
	}
	if s.Count() != 3 {
		t.Errorf("Count = %d, want every listed URL", s.Count())
	}
}

// Two feeds list one address. The answer must not depend on the order in which
// they were loaded.
func TestSharedIndicatorNamesTheSurerFeed(t *testing.T) {
	a := IOC{Type: IOCTypeIP, Value: "192.0.2.10", Source: "tor_exit", Category: CategoryTorExit, Confidence: 50}
	b := IOC{Type: IOCTypeIP, Value: "192.0.2.10", Source: "feodo_tracker", Category: CategoryBotnetC2, Confidence: 90}
	c := IOC{Type: IOCTypeIP, Value: "192.0.2.10", Source: "spamhaus_drop", Category: CategorySpam, Confidence: 90}
	for _, order := range [][]IOC{{a, b, c}, {c, b, a}, {b, a, c}} {
		s := NewIOCStore()
		s.Load(order)
		if m := s.ScoreIP("192.0.2.10"); len(m) != 1 || m[0].Source != "feodo_tracker" {
			t.Errorf("loaded as %v: %+v, want feodo_tracker", order, m)
		}
	}
}

func TestIOCStoreLoadIsAtomicReplace(t *testing.T) {
	s := NewIOCStore()
	s.Load([]IOC{{Type: IOCTypeIP, Value: "192.0.2.10", Source: "a"}})
	s.Load([]IOC{{Type: IOCTypeIP, Value: "203.0.113.5", Source: "b"}}) // replaces, not merges
	if m := s.ScoreIP("192.0.2.10"); len(m) != 0 {
		t.Errorf("old IOC still present after reload: %+v", m)
	}
	if m := s.ScoreIP("203.0.113.5"); len(m) != 1 {
		t.Errorf("new IOC missing after reload: %+v", m)
	}
}

// --- lineFeed.Fetch over a hardened (injected) client ---

func TestLineFeedFetch(t *testing.T) {
	body := "# header\n192.0.2.10\n192.0.2.11\n"
	doer := &fakeDoer{fn: func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != urlFeodo {
			t.Errorf("unexpected URL %s", req.URL)
		}
		return jsonResp(http.StatusOK, body), nil
	}}
	f := NewFeodoTracker(doer)
	iocs, err := f.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(iocs) != 2 {
		t.Fatalf("got %d iocs, want 2", len(iocs))
	}
	if f.Descriptor().AUP.CommercialUse != CommercialAllowed {
		t.Errorf("feodo AUP = %v", f.Descriptor().AUP.CommercialUse)
	}
}

func TestExternalSourceCommercialPostureFailsClosed(t *testing.T) {
	tests := []struct {
		name string
		got  Permission
		want Permission
	}{
		{name: "team-cymru", got: NewCymru(fakeResolver{}).Descriptor().AUP.CommercialUse, want: CommercialUnknown},
		{name: "maxmind-geolite2", got: NewGeo(fakeGeo{}).Descriptor().AUP.CommercialUse, want: CommercialRestricted},
		{name: "peeringdb", got: NewPeeringDB(&fakeDoer{}).Descriptor().AUP.CommercialUse, want: CommercialRestricted},
		{name: "rir-stats", got: NewRIRAllocations().Descriptor().AUP.CommercialUse, want: CommercialUnknown},
		{name: "spamhaus_drop", got: NewSpamhausDROP(&fakeDoer{}).Descriptor().AUP.CommercialUse, want: CommercialRestricted},
		{name: "feodo_tracker", got: NewFeodoTracker(&fakeDoer{}).Descriptor().AUP.CommercialUse, want: CommercialAllowed},
		{name: "sslbl", got: NewSSLBLCerts(&fakeDoer{}).Descriptor().AUP.CommercialUse, want: CommercialAllowed},
		{name: "sslbl_ja3", got: NewSSLBLJA3(&fakeDoer{}).Descriptor().AUP.CommercialUse, want: CommercialAllowed},
		{name: "urlhaus", got: NewURLhaus(&fakeDoer{}).Descriptor().AUP.CommercialUse, want: CommercialRestricted},
		{name: "tor_exit", got: NewTorExit(&fakeDoer{}).Descriptor().AUP.CommercialUse, want: CommercialUnknown},
		{name: "firehol_level1", got: NewFireHOL(&fakeDoer{}).Descriptor().AUP.CommercialUse, want: CommercialRestricted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Fatalf("commercial posture = %q, want %q", tt.got, tt.want)
			}
		})
	}
}

func TestLineFeedFetchErrors(t *testing.T) {
	// non-200 -> error (graceful: caller keeps last-good)
	bad := &fakeDoer{fn: func(*http.Request) (*http.Response, error) {
		return jsonResp(http.StatusServiceUnavailable, "rate limited"), nil
	}}
	if _, err := NewSpamhausDROP(bad).Fetch(context.Background()); err == nil {
		t.Error("want error on non-200")
	}
	// transport error -> error
	boom := &fakeDoer{fn: func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial tcp: no route")
	}}
	if _, err := NewURLhaus(boom).Fetch(context.Background()); err == nil {
		t.Error("want error on transport failure")
	}
	// An otherwise valid prefix does not make a truncated stream acceptable.
	broken := &fakeDoer{fn: func(*http.Request) (*http.Response, error) {
		body, writer := io.Pipe()
		go func() {
			_, _ = io.WriteString(writer, "192.0.2.10\n")
			_ = writer.CloseWithError(errors.New("interrupted feed"))
		}()
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	}}
	if iocs, err := NewFeodoTracker(broken).Fetch(context.Background()); err == nil || len(iocs) != 0 {
		t.Errorf("partial feed read must fail in full; iocs=%v err=%v", iocs, err)
	}
	// The body budget is a validity limit, not permission to accept a prefix.
	line := "#" + strings.Repeat("x", (64<<10)-2) + "\n"
	oversize := &fakeDoer{fn: func(*http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, strings.Repeat(line, 513)), nil
	}}
	if iocs, err := NewFeodoTracker(oversize).Fetch(context.Background()); err == nil || len(iocs) != 0 {
		t.Errorf("oversized feed must fail in full; iocs=%v err=%v", iocs, err)
	}
}

// --- refresher: graceful degradation keeps last-good ---

func TestIntelRefresherGracefulDegradation(t *testing.T) {
	store := NewIOCStore()
	calls := 0
	// a flaky feed: ok on the first refresh, failing on the second
	flaky := &fakeDoer{fn: func(*http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return jsonResp(http.StatusOK, "192.0.2.10\n192.0.2.11\n"), nil
		}
		return jsonResp(http.StatusBadGateway, "down"), nil
	}}
	r := NewIntelRefresher(store, []ThreatIntelSource{NewFeodoTracker(flaky)}, time.Hour, discardLogger())

	if n := r.Refresh(context.Background()); n != 2 {
		t.Fatalf("first refresh loaded %d, want 2", n)
	}
	// second refresh: feed is down -> last-good (2) is retained, store not emptied
	if n := r.Refresh(context.Background()); n != 2 {
		t.Fatalf("second refresh loaded %d, want last-good 2", n)
	}
	if m := store.ScoreIP("192.0.2.10"); len(m) != 1 {
		t.Errorf("last-good IOC dropped after feed outage: %+v", m)
	}
}

func TestIntelRefresherOversizedLineKeepsLastGood(t *testing.T) {
	store := NewIOCStore()
	calls := 0
	feed := &fakeDoer{fn: func(*http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return jsonResp(http.StatusOK, "192.0.2.10\n192.0.2.11\n"), nil
		}
		return jsonResp(http.StatusOK, "192.0.2.11\n"+strings.Repeat("x", 1<<20)+"\n"), nil
	}}
	r := NewIntelRefresher(store, []ThreatIntelSource{NewFeodoTracker(feed)}, time.Hour, discardLogger())
	if n := r.Refresh(context.Background()); n != 2 {
		t.Fatalf("initial refresh = %d, want two IOCs", n)
	}
	if n := r.Refresh(context.Background()); n != 2 {
		t.Fatalf("oversized feed replaced the last-good set with %d IOCs", n)
	}
	if len(store.ScoreIP("192.0.2.10")) != 1 || r.Status()[0].Health.Status != "degraded" {
		t.Fatalf("oversized feed did not preserve last-good and report degraded: status=%+v", r.Status()[0])
	}
}

func TestIntelRefresherUnionAcrossSources(t *testing.T) {
	store := NewIOCStore()
	a := &fakeDoer{fn: func(*http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, "192.0.2.10\n"), nil
	}}
	b := &fakeDoer{fn: func(*http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, "198.51.100.0/24 ; SBL1\n"), nil
	}}
	r := NewIntelRefresher(store, []ThreatIntelSource{NewFeodoTracker(a), NewSpamhausDROP(b)}, time.Hour, discardLogger())
	if n := r.Refresh(context.Background()); n != 2 {
		t.Fatalf("union loaded %d, want 2", n)
	}
	if len(store.ScoreIP("192.0.2.10")) != 1 || len(store.ScoreIP("198.51.100.5")) != 1 {
		t.Error("union of feeds not both queryable")
	}
}

func TestNewIntelFeeds(t *testing.T) {
	names := func(m Mirror) (out []string) {
		for _, feed := range NewIntelFeeds(append(IntelFeedNames(), "bogus"), nil, m) {
			out = append(out, feed.Descriptor().Name)
		}
		return out
	}
	// URLhaus wants a personal key as a part of the address, so only a mirror can serve it.
	if got := names(Mirror{}); len(got) != len(IntelFeedNames())-1 || slices.Contains(got, "urlhaus") {
		t.Errorf("without a mirror: %v", got)
	}
	if got := names(NewMirror("/srv/feeds")); !slices.Equal(got, IntelFeedNames()) {
		t.Errorf("with a mirror: %v", got)
	}
	for _, feed := range NewIntelFeeds(IntelFeedNames(), nil, Mirror{}) {
		if lf, ok := feed.(*lineFeed); !ok || !strings.HasPrefix(lf.url, "https://") {
			t.Errorf("%s has no address of its own", feed.Descriptor().Name)
		}
	}
	if _, ok := NewIntelFeed("bogus", nil); ok {
		t.Error("bogus feed should be unknown")
	}
}
