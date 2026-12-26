// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/ai/mcp"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// pathWay is one way under which rounds of a path are kept: a host, as one place sees it.
type pathWay struct{ from, key string }

// pathWays lists the ways to a target: from the control plane, and from each agent that measures a test of it. The
// target is a host, a URL, or the name or the id of a test.
func (b mcpBackend) pathWays(ctx context.Context, p *auth.Principal, target string) ([]pathWay, error) {
	host := pathHost(target)
	ways := []pathWay{{"control plane", host}}
	if b.pool == nil {
		return ways, nil
	}
	var tests []store.Test
	var agents map[string]string
	if err := b.scope(ctx, p, func(ctx context.Context, sc tenancy.Scope) (err error) {
		if tests, err = (store.Tests{}).ListPage(ctx, sc, "", mcpMaxListedTests); err == nil {
			agents, err = (store.Agents{}).AllNames(ctx, sc)
		}
		return err
	}); err != nil {
		return nil, err
	}
	measuredBy := map[string][]string{}
	if b.owner != nil && b.owner.latestResults != nil {
		for _, rv := range b.owner.latestResults.List(p.TenantID) {
			measuredBy[rv.Attributes[otel.AttrTestID]] = append(measuredBy[rv.Attributes[otel.AttrTestID]], rv.AgentID)
		}
	}
	for _, test := range tests {
		its := pathHost(test.Target)
		if test.ID != target && !strings.EqualFold(test.Name, target) && its != host {
			continue
		}
		for _, id := range append(participants(test), measuredBy[test.ID]...) {
			if name, exists := agents[id]; exists {
				ways = append(ways, pathWay{cmp.Or(name, id), path.VantageKey(its, path.AgentVantage(id))})
			}
		}
		if its != host {
			ways = append(ways, pathWay{"control plane", its})
		}
	}
	slices.SortFunc(ways, func(a, b pathWay) int { return cmp.Or(cmp.Compare(a.from, b.from), cmp.Compare(a.key, b.key)) })
	ways = slices.Compact(ways)
	return ways[:min(len(ways), maxPathWays)], nil
}

const maxPathWays = 100 // reads for one question

// GetPath returns the newest path to a target, and from where else there is one. The console traces from each agent, and
// this read only the control plane's own: it said that there is no path which everybody could see (DPR-1431).
func (b mcpBackend) GetPath(ctx context.Context, p *auth.Principal, target, from string) (mcp.PathResult, error) {
	release, err := b.beginQuery(ctx, p)
	if err != nil {
		return mcp.PathResult{}, err
	}
	defer release()
	ways, err := b.pathWays(ctx, p, strings.TrimSpace(target))
	if err != nil {
		return mcp.PathResult{}, err
	}
	type seen struct {
		from  string
		round pathstore.Snapshot
	}
	var found []seen
	for _, way := range ways {
		rounds, err := b.pathStore.History(ctx, p.TenantID, way.key, pathstore.HistoryQuery{Limit: 1})
		if err != nil {
			return mcp.PathResult{}, err
		}
		if len(rounds) > 0 {
			found = append(found, seen{way.from, rounds[0]})
		}
	}
	slices.SortStableFunc(found, func(a, b seen) int { return b.round.ObservedAt.Compare(a.round.ObservedAt) })
	out := mcp.PathResult{Target: target}
	for _, one := range found {
		if !out.Found && (from == "" || strings.EqualFold(from, one.from)) {
			out = pathResult(one.round.Path, target)
			out.From, out.ObservedAt = one.from, one.round.ObservedAt
		}
	}
	for _, one := range found {
		if one.from != out.From {
			out.Others = append(out.Others, mcp.PathFrom{From: one.from, ObservedAt: one.round.ObservedAt, DestinationReached: one.round.Path.DestinationReached})
		}
	}
	return out, nil
}

func pathResult(traced path.Path, target string) mcp.PathResult {
	out := mcp.PathResult{Found: true, Target: target, Mode: traced.Mode, DestinationReached: traced.DestinationReached, Hops: make([]mcp.PathHop, 0, len(traced.Hops))}
	for _, h := range traced.Hops {
		hop := mcp.PathHop{TTL: h.TTL, Nodes: make([]mcp.PathNode, 0, len(h.Nodes))}
		for _, n := range h.Nodes {
			hop.Nodes = append(hop.Nodes, mcp.PathNode{IP: n.IP, Sent: n.Sent, Received: n.Received, LossRatio: n.LossRatio, RTTAvgMs: n.RTTAvgMs, RTTMaxMs: n.RTTMaxMs, MPLS: len(n.MPLS) > 0})
		}
		out.Hops = append(out.Hops, hop)
	}
	return out
}

// GetBGPEvents lists what happened to the routes, as the console's page does: what the watch over the prefixes found,
// and changes of routes that somebody reported.
func (b mcpBackend) GetBGPEvents(ctx context.Context, p *auth.Principal, prefix string, limit int) (mcp.EventsResult, error) {
	reported, err := b.queryEvents(ctx, p, map[string]string{"type": "bgp", "prefix": prefix}, limit)
	if err != nil || b.pool == nil {
		return reported, err
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var found []bgpEventItem
	if err := b.scope(ctx, p, func(ctx context.Context, sc tenancy.Scope) (err error) {
		found, err = listBGPEventItems(ctx, sc, strings.TrimSpace(prefix), "", limit+1)
		return err
	}); err != nil {
		return mcp.EventsResult{}, err
	}
	rows := make([]ai.Row, 0, len(found)+len(reported.Events))
	for _, event := range found {
		summary := event.Summary
		if event.OverAt != nil {
			summary = strings.TrimSpace(summary + " It was over at " + event.OverAt.UTC().Format(time.RFC3339) + ".")
		}
		rows = append(rows, ai.Row{"id": event.ID, "kind": event.Kind, "plane": "bgp", "title": event.Title, "summary": summary,
			"target": event.Target, "prefix": event.Prefix, "occurred_at": event.OccurredAt})
	}
	rows = append(mcp.SanitizeEventRows(rows), reported.Events...)
	at := func(row ai.Row) time.Time { at, _ := row["occurred_at"].(time.Time); return at }
	slices.SortStableFunc(rows, func(a, b ai.Row) int { return at(b).Compare(at(a)) })
	return mcp.EventsResult{Events: rows[:min(limit, len(rows))], Truncated: reported.Truncated || len(rows) > limit, Note: reported.Note}, nil
}
