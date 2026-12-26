// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	gouuid "github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/agenttransport"
	"github.com/ctlplne/probectl/internal/bgp"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// recordedRouter plays what an FRR 10.7.1 router said over BMP. The marks are where each part of it ends.
type recordedRouter struct {
	t      *testing.T
	said   []byte
	at     int
	clock  time.Time
	feeds  *RouterFeeds
	feed   agenttransport.RouteFeed
	tenant string
	agent  string
}

const (
	tableTold     = 3443 // it has told its table: two networks of its provider, and its own 198.51.100.0/24
	strangerCame  = 4139 // AS64666 announces 198.51.100.0/25, by way of the provider
	otherWay      = 5538 // 198.18.10.0/24 is reached by way of AS64502
	strangerLeft  = 6162
	networkLeft   = 6728 // the provider takes an IPv6 network back
	providerDown  = 6798
	providerAgain = 8876
)

func (r *recordedRouter) open(resume string) {
	r.t.Helper()
	feed, err := r.feeds.OpenRoutes(r.t.Context(), r.tenant, r.agent, "::ffff:127.0.0.1", resume)
	if err != nil {
		r.t.Fatal(err)
	}
	r.feed = feed
}

// until plays the recording up to a mark, in pieces that end anywhere.
func (r *recordedRouter) until(mark int) {
	r.t.Helper()
	messages, rest, err := bgp.SplitBMP(r.said[r.at:mark])
	if err != nil || len(rest) != 0 {
		r.t.Fatalf("the mark %d is not between two messages (%v)", mark, err)
	}
	if err := r.feed.Take(r.t.Context(), messages); err != nil {
		r.t.Fatal(err)
	}
	if err := r.feed.Settle(r.t.Context()); err != nil {
		r.t.Fatal(err)
	}
	r.at = mark
}

// The router is played through everything that the first evaluation of routing missed: a stranger announced a part of the
// company's own network, its router heard it, and probectl said "No routing anomalies" (DPR-1387).
func TestWhatTheOwnRouterHearsRaisesAnAlarm(t *testing.T) {
	recording, err := os.ReadFile("../bgp/testdata/feed/frr-10.7.1.bmp")
	if err != nil {
		t.Fatal(err)
	}
	f := newRoleExplanationAPIFixture(t)
	owner, other := f.tenants[0], f.tenants[1]
	log := slog.New(slog.DiscardHandler)
	router := &recordedRouter{t: t, said: recording, clock: time.Unix(1798262616, 0).UTC(), tenant: owner, agent: gouuid.NewString()}
	watch := NewRouterWatch(f.pool, func() opendata.RPKISnapshot { return opendata.RPKISnapshot{} }, 10*time.Minute, nil, log)
	watch.now = func() time.Time { return router.clock }
	router.feeds = NewRouterFeeds(f.pool, watch, log)
	router.feeds.now = watch.now

	save := func(tenant, prefix string, origins ...uint32) (saved store.BGPVisibilityMonitor) {
		t.Helper()
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) (err error) {
			saved, err = (store.BGPVisibility{}).SaveMonitor(ctx, sc, store.BGPVisibilityMonitor{Prefix: netip.MustParsePrefix(prefix), MinimumVisibleBasisPoints: 8000,
				ExpectedOrigins: origins, AlertOnOrigin: len(origins) > 0, AlertOnLoss: true, AlertOnPath: true})
			return err
		})
		return saved
	}
	ours, theirs := save(owner, "198.51.100.0/24", 64510), save(owner, "198.18.10.0/24", 64810)
	save(other, "198.51.100.0/24", 64510)
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error { // the watches are older than the recording
		_, err := sc.Q.Exec(ctx, `UPDATE bgp_visibility_monitors SET created_at = $1`, router.clock.Add(-time.Hour))
		return err
	})
	// told are the open incidents and those that are over, by what they are called.
	told := func(tenant string) (open, over []string) {
		t.Helper()
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			found, _, err := (store.Incidents{}).List(ctx, sc, 100)
			if err != nil {
				return err
			}
			if err := (store.Incidents{}).Recovered(ctx, sc, pointersTo(found)...); err != nil {
				return err
			}
			for _, inc := range found {
				if inc.RecoveredAt != nil {
					over = append(over, inc.Title)
				} else {
					open = append(open, inc.Title)
				}
			}
			return nil
		})
		slices.Sort(open)
		slices.Sort(over)
		return open, over
	}
	expect := func(when string, wantOpen, wantOver []string) {
		t.Helper()
		if open, over := told(owner); !slices.Equal(open, wantOpen) || !slices.Equal(over, wantOver) {
			t.Fatalf("%s:\n  open %q\n  want %q\n  over %q\n  want %q", when, open, wantOpen, over, wantOver)
		}
	}
	// ways are the routes to a network and its parts, as the router has them now.
	ways := func(prefix string) (out []string) {
		t.Helper()
		f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
			routes, err := (store.BGPRouters{}).Around(ctx, sc, "", []netip.Prefix{netip.MustParsePrefix(prefix)}, 100)
			for _, r := range routes {
				out = append(out, strings.TrimSpace(r.Prefix.String()+" "+r.View+" "+asPathText(r.Path)))
			}
			return err
		})
		return out
	}

	router.open("")
	router.until(tableTold)
	expect("it told its table", nil, nil)
	const name = "00122cedb9c4"
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		routers, err := (store.BGPRouters{}).List(ctx, sc)
		if err != nil || len(routers) != 1 || routers[0].Name != name || routers[0].Address != "127.0.0.1" || routers[0].Description != "FRRouting 10.7.1_git" ||
			routers[0].ConnectedAt == nil || routers[0].Unreadable != 0 || len(routers[0].Neighbors) != 3 {
			t.Fatalf("the routers are %+v (%v)", routers, err)
		}
		var neighbors []string
		for _, n := range routers[0].Neighbors {
			neighbors = append(neighbors, strings.TrimSpace(n.Address+" "+asPathText([]uint32{n.ASN})+" "+strings.Repeat("|", int(n.Prefixes))))
		}
		if want := []string{"AS64510 ||||||", "10.232.7.10 AS64501 ||", "fd00:232:7::10 AS64501 ||"}; !slices.Equal(neighbors, want) {
			t.Errorf("its neighbors are %q, want %q", neighbors, want)
		}
		return nil
	})
	if got, want := ways("198.18.10.0/24"), []string{"198.18.10.0/24 chosen AS64501 AS64810", "198.18.10.0/24 accepted AS64501 AS64810"}; !slices.Equal(got, want) {
		t.Errorf("it reaches the network by %q, want %q", got, want)
	}

	router.clock = time.Unix(1798262623, 0).UTC()
	router.until(strangerCame)
	hijack := "AS64666 announces 198.51.100.0/25, a part of your 198.51.100.0/24"
	expect("a stranger announces a part of our network", []string{hijack}, nil)
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		found, _, err := (store.Incidents{}).List(ctx, sc, 1)
		if err != nil {
			return err
		}
		inc, err := (store.Incidents{}).Get(ctx, sc, found[0].ID)
		if err != nil {
			return err
		}
		if s := inc.Signals[0]; inc.Severity != incident.SeverityCritical || s.Kind != "bgp.possible_hijack" || s.Attributes["new_as_path"] != "64501,64900,64666" ||
			s.Summary != name+" hears it from AS64501 (10.232.7.10), by way of AS64501 AS64900 AS64666, and sends its own traffic there." {
			t.Errorf("it is told as %s %s: %q %v", inc.Severity, s.Kind, s.Summary, s.Attributes)
		}
		monitor, err := store.BGPVisibilityMonitorInScope(ctx, sc, ours.ID)
		if err != nil {
			return err
		}
		if len(monitor.Findings) != 1 || monitor.Findings[0].Router != name || monitor.Findings[0].ASN != 64666 || monitor.Findings[0].Peers != 1 || !monitor.Findings[0].Told {
			t.Errorf("the watch says %+v", monitor.Findings)
		}
		return nil
	})

	router.clock = time.Unix(1798262632, 0).UTC()
	router.until(otherWay)
	detour := "The way from " + name + " to 198.18.10.0/24 changed"
	expect("a network is reached another way", []string{hijack, detour}, nil)

	router.until(strangerLeft)
	expect("the stranger is gone", []string{detour}, []string{hijack})

	router.until(networkLeft)
	router.clock = time.Unix(1798262641, 0).UTC()
	router.until(providerDown)
	lost := name + " has no route to 198.18.10.0/24 any more"
	expect("the provider is down", []string{lost}, []string{hijack})
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		found, err := queryIncidentSignals(ctx, sc, "bgp.visibility_lost")
		if want := "The last one came from AS64501 (10.232.7.10), by way of AS64501 AS64502 AS64900 AS64810. The session with AS64501 (10.232.7.10) ended: somebody switched it off."; err != nil || len(found) != 1 || found[0] != want {
			t.Errorf("the lost route is told as %q (%v), want %q", found, err, want)
		}
		return nil
	})
	if got := ways("198.18.10.0/24"); len(got) != 0 {
		t.Errorf("a neighbor that is down still gives %q", got)
	}
	// A session that is down for a moment is no news, and one that stays down is.
	if err := watch.lookAfter(t.Context(), tenancy.ID(owner), false); err != nil {
		t.Fatal(err)
	}
	expect("the session is down for a second", []string{lost}, []string{hijack})
	router.clock = router.clock.Add(70 * time.Second)
	session := name + " lost its session with AS64501 (10.232.7.10)"
	for range 2 {
		if err := router.feed.Settle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := watch.lookAfter(t.Context(), tenancy.ID(owner), true); err != nil {
			t.Fatal(err)
		}
	}
	expect("the session is down for a minute", []string{lost, session}, []string{hijack})

	router.until(providerAgain)
	if err := watch.lookAfter(t.Context(), tenancy.ID(owner), false); err != nil {
		t.Fatal(err)
	}
	expect("the provider is back", nil, []string{lost, session, hijack})

	// The history of the watch says what the way was at each time. The network had come 23 seconds before the router
	// told of it.
	history := func(monitor string) (out []string) {
		t.Helper()
		f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
			records, _, err := store.BGPASPathHistoryInScope(ctx, sc, store.BGPASPathHistorySelection{Monitor: monitor, From: router.clock.Add(-24 * time.Hour), To: router.clock.Add(time.Hour), Limit: 100},
				store.BGPRoutingBudget{MemoryBytes: 1 << 26, WorkUnits: 1 << 26, StateBytes: 1 << 26})
			slices.Reverse(records)
			for _, r := range records {
				if strings.Contains(string(r.Original), `"view":"accepted"`) || strings.Contains(string(r.Original), `"view": "accepted"`) {
					out = append(out, r.SourceKind+" "+r.Kind)
				}
			}
			return err
		})
		return out
	}
	if got, want := history(theirs.ID), []string{"router announcement", "router path_change", "router withdrawal", "router announcement"}; !slices.Equal(got, want) {
		t.Errorf("the history of the network says %q, want %q", got, want)
	}

	// The connection rolls over in order: the router notices nothing, and neither does anybody else.
	resume, err := router.feed.End(t.Context(), true)
	if err != nil || resume == "" {
		t.Fatalf("a feed that ended in order cannot go on: %q (%v)", resume, err)
	}
	before := history(theirs.ID)
	router.open(resume)
	introduction, _, _ := bgp.SplitBMP(recording[:866]) // who it is, and its neighbors
	if err := router.feed.Take(t.Context(), introduction); err != nil {
		t.Fatal(err)
	}
	if err := router.feed.Settle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if after := history(theirs.ID); !slices.Equal(after, before) || len(ways("198.18.10.0/24")) != 2 {
		t.Errorf("after the roll-over the history says %q, and the routes are %q", after, ways("198.18.10.0/24"))
	}
	other2, err := router.feeds.OpenRoutes(t.Context(), other, router.agent, "127.0.0.1", resume)
	if err != nil {
		t.Fatal(err)
	}
	if err := other2.Take(t.Context(), introduction); err != nil {
		t.Fatal(err)
	}
	if err := other2.Settle(t.Context()); err == nil {
		t.Error("another tenant went on with this router's feed")
	}

	// It breaks off, and the router comes back with its first table. It knows nothing of the detour any more.
	if _, err := router.feed.End(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		routers, err := (store.BGPRouters{}).List(ctx, sc)
		if err != nil || len(routers) != 1 || routers[0].ConnectedAt != nil || routers[0].LostAt == nil {
			t.Errorf("after the feed broke off: %+v (%v)", routers, err)
		}
		return nil
	})
	if got := ways("198.18.10.0/24"); len(got) != 2 {
		t.Errorf("what it had last is forgotten: %q", got)
	}
	router.at = 0
	router.clock = router.clock.Add(time.Hour)
	router.open("")
	router.until(tableTold)
	if got, want := ways("198.18.10.0/24"), []string{"198.18.10.0/24 chosen AS64501 AS64810", "198.18.10.0/24 accepted AS64501 AS64810"}; !slices.Equal(got, want) {
		t.Errorf("after it came back it reaches the network by %q, want %q", got, want)
	}

	if open, over := told(other); len(open)+len(over) != 0 {
		t.Errorf("the other tenant was told %q and %q", open, over)
	}
	f.in(other, func(ctx context.Context, sc tenancy.Scope) error {
		routers, err := (store.BGPRouters{}).List(ctx, sc)
		routes, err2 := (store.BGPRouters{}).Around(ctx, sc, "", []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, 100)
		if err != nil || err2 != nil || len(routers) != 0 || len(routes) != 0 {
			t.Errorf("the other tenant sees %d routers and %d routes (%v, %v)", len(routers), len(routes), err, err2)
		}
		return nil
	})
}

// The same story from the versions that Linux distributions ship. They write their own number into each path, and the
// older one does not say which route it uses, so that is claimed only where it has no choice.
func TestOlderRoutersRaiseTheSameAlarms(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	for lane, c := range []struct {
		version                                    string
		table, stranger, detour, gone, down, whole int
		heard, detoured                            string
		after                                      []string // the session with the first provider goes, and comes back
	}{
		{"8.4.4", 1204, 1396, 1515, 1591, 1731, 2201, "01d8a29a65b1 hears it from AS64501 (10.0.1.2), by way of AS64501 AS64900 AS64666. It accepts it and has no other route to exactly this network, so its own traffic goes there.",
			"It was AS64501 AS64900 AS64810, and is AS64501 AS64777 AS64900 AS64810 now. The other way, AS64502 AS64900 AS64810, is still there.",
			[]string{"AS64501 AS64777 AS64900 AS64810 is gone, and AS64502 AS64900 AS64810 is left.",
				"AS64501 AS64777 AS64900 AS64810 is new, beside AS64502 AS64900 AS64810."}},
		{"10.3", 1825, 2133, 2367, 2519, 2589, 3069, "881fe7bcbba7 hears it from AS64501 (10.0.1.2), by way of AS64501 AS64900 AS64666, and sends its own traffic there.",
			"It was AS64501 AS64900 AS64810, and is AS64502 AS64900 AS64810 now.", nil}, // it used the second one already
	} {
		recording, err := os.ReadFile("../bgp/testdata/feed/frr-" + c.version + ".bmp")
		if err != nil {
			t.Fatal(err)
		}
		tenant, log := f.tenants[lane], slog.New(slog.DiscardHandler)
		router := &recordedRouter{t: t, said: recording, clock: time.Unix(1798287600, 0).UTC(), tenant: tenant, agent: gouuid.NewString()}
		watch := NewRouterWatch(f.pool, func() opendata.RPKISnapshot { return opendata.RPKISnapshot{} }, 10*time.Minute, nil, log)
		watch.now = func() time.Time { return router.clock }
		router.feeds = NewRouterFeeds(f.pool, watch, log)
		router.feeds.now = watch.now
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for prefix, origin := range map[string]uint32{"198.51.100.0/24": 64510, "198.18.10.0/24": 64810} {
				if _, err := (store.BGPVisibility{}).SaveMonitor(ctx, sc, store.BGPVisibilityMonitor{Prefix: netip.MustParsePrefix(prefix), MinimumVisibleBasisPoints: 9500,
					ExpectedOrigins: []uint32{origin}, AlertOnOrigin: true, AlertOnLoss: true, AlertOnPath: true}); err != nil {
					return err
				}
			}
			return nil
		})
		said := func(when string, want ...string) {
			t.Helper()
			f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
				var got []string
				for _, kind := range []string{"bgp.possible_hijack", "bgp.path_change", "bgp.over", "bgp.visibility_lost", "bgp.neighbor_down"} {
					found, err := queryIncidentSignals(ctx, sc, kind)
					if err != nil {
						return err
					}
					got = append(got, found...)
				}
				if !slices.Equal(got, want) {
					t.Errorf("FRRouting %s, %s:\n got %q\nwant %q", c.version, when, got, want)
				}
				return nil
			})
		}
		router.open("")
		router.until(c.table)
		said("it told its table")
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			routers, err := (store.BGPRouters{}).List(ctx, sc)
			if err != nil || len(routers) != 1 || routers[0].Unreadable != 0 || len(routers[0].Neighbors) != 3 {
				t.Errorf("FRRouting %s: the routers are %+v (%v)", c.version, routers, err)
			}
			own, err := (store.BGPRouters{}).Exactly(ctx, sc, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, 10)
			if err != nil || len(own) != 1 || own[0].Origin != 64510 || own[0].Neighbor != "" || len(own[0].Path) != 0 {
				t.Errorf("FRRouting %s: its own network is %+v (%v)", c.version, own, err)
			}
			return nil
		})
		router.until(c.stranger)
		said("the stranger came", c.heard)
		router.until(c.detour)
		said("the provider took a detour", c.heard, c.detoured)
		router.until(c.gone)
		over := router.nameOf(t, f) + " does not hear it any more."
		said("the stranger went", c.heard, c.detoured, over)
		for _, mark := range []int{c.down, c.whole} {
			router.clock = router.clock.Add(time.Second)
			router.until(mark)
		}
		said("the session came back", append(append([]string{c.heard, c.detoured}, c.after...), over)...)
	}
}

// nameOf is what the router calls itself.
func (r *recordedRouter) nameOf(t *testing.T, f *roleExplanationAPIFixture) (name string) {
	t.Helper()
	f.in(r.tenant, func(ctx context.Context, sc tenancy.Scope) error {
		routers, err := (store.BGPRouters{}).List(ctx, sc)
		if err == nil && len(routers) == 1 {
			name = routers[0].Name
		}
		return err
	})
	return name
}

// Whoever hears of a stolen network asks who has it, which part, who told, and whether it is still so. The evaluator of
// this found no page that answered (DPR-1391, DPR-1397).
func TestTheOwnRoutersAnswerOverTheAPI(t *testing.T) {
	recording, err := os.ReadFile("../bgp/testdata/feed/frr-10.7.1.bmp")
	if err != nil {
		t.Fatal(err)
	}
	f := newRoleExplanationAPIFixture(t)
	owner, other := f.tenants[0], f.tenants[1]
	file := filepath.Join(t.TempDir(), "signed-origins.json")
	if err := os.WriteFile(file, fmt.Appendf(nil, `{"metadata":{"buildtime":%q},"roas":[{"asn":64510,"prefix":"198.51.100.0/24","maxLength":24},{"asn":64810,"prefix":"198.18.10.0/24","maxLength":24}]}`,
		time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	signed, err := opendata.LoadRPKIVRPs(t.Context(), file, time.Hour, 1<<20, 1<<20, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	enricher := opendata.NewEnricher(nil)
	enricher.UseRPKI(signed)
	f.server.WithOpenDataStatus(enricher, nil, nil).WithRouterWatch(nil)
	socket := httptest.NewTLSServer(f.server.Handler())
	t.Cleanup(socket.Close)
	for _, tenant := range f.tenants {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for _, permission := range []string{permAlertWrite, permIncidentRead} {
				if err := (store.Roles{}).AddPermission(ctx, sc, f.roles[tenant], permission); err != nil {
					return err
				}
			}
			return nil
		})
	}
	call := func(tenant, method, path string, body any, want int, into any) {
		t.Helper()
		raw := callSeasonalAPI(t, socket, f.tokens[tenant], method, path, body, want)
		if into != nil {
			if err := json.Unmarshal(raw, into); err != nil {
				t.Fatal(err)
			}
		}
	}
	const watched = "198.51.100.0/24"
	var saved store.BGPVisibilityMonitor
	call(owner, http.MethodPut, "/v1/bgp/visibility", map[string]any{"prefix": watched, "minimum_visible_basis_points": 9500, "expected_origins": []int{64510},
		"alert_on_origin": true, "alert_on_path": true}, http.StatusOK, &saved)
	if !saved.AlertOnPath {
		t.Error("the watch forgot to tell of another way")
	}

	agent := gouuid.NewString()
	router := &recordedRouter{t: t, said: recording, tenant: owner, agent: agent, feeds: NewRouterFeeds(f.pool, f.server.RouterWatch(), slog.New(slog.DiscardHandler)),
		clock: time.Unix(1798262623, 0).UTC()}
	router.feeds.now = func() time.Time { return router.clock }
	f.server.RouterWatch().now = router.feeds.now
	router.open("")
	router.until(strangerCame)

	type routerList struct {
		Items   []store.BGPRouter
		Running bool `json:"bgp_running"`
	}
	routers := func(tenant string) (out routerList) {
		t.Helper()
		call(tenant, http.MethodGet, "/v1/bgp/routers", nil, http.StatusOK, &out)
		return out
	}
	mine := routers(owner)
	if len(mine.Items) != 1 || !mine.Running || len(mine.Items[0].Neighbors) != 3 || mine.Items[0].AgentOnline {
		t.Fatalf("the routers are %+v", mine)
	}
	if theirs := routers(other); len(theirs.Items) != 0 || theirs.Running {
		t.Errorf("the other tenant sees %+v", theirs)
	}
	routes := func(tenant, query string) (out bgpRoutes, said []string) {
		t.Helper()
		call(tenant, http.MethodGet, "/v1/bgp/routes?"+query, nil, http.StatusOK, &out)
		for _, r := range out.Items {
			line := fmt.Sprintf("%s from %q: %s, %s", r.Prefix, r.Neighbor, asPathText(r.Path), r.RPKI)
			if r.Used != nil && *r.Used {
				line += ", used"
			}
			said = append(said, line)
		}
		return out, said
	}
	const theStranger = `198.51.100.0/25 from "10.232.7.10": AS64501 AS64900 AS64666, invalid, used`
	for query, want := range map[string][]string{
		"network=198.51.100.0/24":    {`198.51.100.0/24 from "": , valid, used`, theStranger},
		"network=198.51.100.7":       {theStranger}, // the smallest network around an address
		"network=198.51.100.200":     {`198.51.100.0/24 from "": , valid, used`},
		"network=2001:db8:ffff::/48": nil,
		"rpki=invalid":               {theStranger},
	} {
		if answer, got := routes(owner, query); !slices.Equal(got, want) || !answer.Running || !answer.SignedOrigins.Current {
			t.Errorf("%s:\n got %q\nwant %q", query, got, want)
		}
		if answer, got := routes(other, query); len(got) != 0 || answer.Running {
			t.Errorf("%s: the other tenant is told %q", query, got)
		}
	}
	if answer, _ := routes(owner, "rpki=invalid"); answer.Invalid == nil || *answer.Invalid != 1 || answer.Compared == nil || *answer.Compared < 4 || len(answer.Items) != 1 ||
		!slices.Equal(answer.Items[0].Signed, []opendata.RPKIVRP{{Prefix: netip.MustParsePrefix("198.51.100.0/24"), MaxLength: 24, ASN: 64510}}) {
		t.Errorf("compared %v, invalid %v: %+v", answer.Compared, answer.Invalid, answer.Items)
	}
	for _, query := range []string{"", "network=198.51.100.0/24&rpki=invalid", "rpki=valid", "network=our%20network", "network=fe80::1%25eth0"} {
		call(owner, http.MethodGet, "/v1/bgp/routes?"+query, nil, http.StatusUnprocessableEntity, nil)
	}

	now := func() watchedPrefix {
		t.Helper()
		var list bgpVisibilityMonitors
		call(owner, http.MethodGet, "/v1/bgp/visibility", nil, http.StatusOK, &list)
		if len(list.Items) != 1 {
			t.Fatalf("the watch list holds %d prefixes", len(list.Items))
		}
		return list.Items[0]
	}
	if item := now(); len(item.Routers) != 1 || !item.Routers[0].Connected || !slices.Equal(item.Routers[0].Origins, []watchedOrigin{{ASN: 64510, RPKI: "valid"}}) || len(item.Findings) != 1 {
		t.Errorf("the watched prefix is %+v", item)
	}
	events := func() (out []string) {
		t.Helper()
		var page struct{ Items []bgpEventItem }
		call(owner, http.MethodGet, "/v1/bgp/events", nil, http.StatusOK, &page)
		for _, e := range page.Items {
			out = append(out, fmt.Sprintf("%s, lasting %t, over %t", e.Title, e.Lasting, e.OverAt != nil))
		}
		return out
	}
	const hijack = "AS64666 announces 198.51.100.0/25, a part of your 198.51.100.0/24, lasting true, over "
	if got := events(); !slices.Equal(got, []string{hijack + "false"}) {
		t.Errorf("while the stranger is there: %q", got)
	}

	// Every recorded path names the router and who gave it the route, also to somebody who may not see the inventory.
	var history struct {
		Items    []bgpASPathHistoryRow
		Withheld int
	}
	read := "/v1/bgp/visibility/" + saved.ID + "/paths?source=router&from=2026-12-26T00:00:00Z&to=2026-12-27T00:00:00Z"
	call(owner, http.MethodGet, read, nil, http.StatusOK, &history)
	var said []string
	for _, row := range history.Items {
		if row.Router != nil && row.Router.Neighbor != "" {
			said = append(said, fmt.Sprintf("%s %s %s from AS%d, incidents %d", row.Kind, row.Router.Prefix, row.Router.Router, row.Router.NeighborASN, len(row.Incidents)))
		}
	}
	if want := []string{"announcement 198.51.100.0/25 00122cedb9c4 from AS64501, incidents 1"}; !slices.Equal(said, want) || history.Withheld != 0 {
		t.Errorf("the recorded paths are %q, want %q (withheld %d)", said, want, history.Withheld)
	}
	call(other, http.MethodGet, read, nil, http.StatusNotFound, nil)

	// A router that is there cannot be removed, and nobody else can remove it.
	remove := "/v1/bgp/routers/" + mine.Items[0].ID
	call(owner, http.MethodDelete, remove, nil, http.StatusConflict, nil)
	call(other, http.MethodDelete, remove, nil, http.StatusNotFound, nil)
	router.until(strangerLeft)
	if got := events(); !slices.Equal(got, []string{hijack + "true"}) {
		t.Errorf("after the stranger left: %q", got)
	}

	// The router comes back with the stranger's route, and is then taken out of service. Nobody can see any more
	// whether the route is still there, so the finding ends with the router.
	if _, err := router.feed.End(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	router.at, router.clock = 0, router.clock.Add(time.Hour)
	router.open("")
	router.until(strangerCame)
	if got := events(); !slices.Equal(got, []string{hijack + "false", hijack + "true"}) {
		t.Errorf("after the stranger came back: %q", got)
	}
	if _, err := router.feed.End(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if again := routers(owner); again.Running || len(again.Items) != 1 || again.Items[0].LostAt == nil {
		t.Errorf("after the router went: %+v", again)
	}
	call(owner, http.MethodDelete, remove, nil, http.StatusNoContent, nil)
	call(owner, http.MethodDelete, remove, nil, http.StatusNotFound, nil)
	if got := events(); !slices.Equal(got, []string{hijack + "true", hijack + "true"}) {
		t.Errorf("after the router was removed: %q", got)
	}
	if item := now(); len(item.Routers) != 0 || len(item.Findings) != 0 {
		t.Errorf("the watched prefix still speaks of the router: %+v", item)
	}
	if _, got := routes(owner, "network=198.51.100.0/24"); len(got) != 0 {
		t.Errorf("its routes are still there: %q", got)
	}
}

func queryIncidentSignals(ctx context.Context, sc tenancy.Scope, kind string) (summaries []string, err error) {
	rows, err := sc.Q.Query(ctx, `SELECT summary FROM incident_signals WHERE kind = $1 ORDER BY occurred_at`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		summaries = append(summaries, s)
	}
	return summaries, rows.Err()
}
