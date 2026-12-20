// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"context"
	"fmt"
	"sort"
	"time"
)

// Conversation is one tenant's stored flow records between two addresses on
// one destination port: how many records, their scaled bytes, and when the
// first and last were seen. The segmentation validator rebuilds its state
// from these after a restart (FX-48, F43).
type Conversation struct {
	Src     string
	Dst     string
	DstPort uint16
	Flows   uint64
	Bytes   uint64
	First   time.Time
	Last    time.Time
}

// ConversationReader reads one tenant's flows dated in [from, to) grouped by
// source, destination and destination port, earliest first. A record with no
// scaled bytes counts its raw bytes, as the live path does. The read is scoped
// to the tenant in storage and refuses with ErrGroupLimit past limit groups.
type ConversationReader interface {
	Conversations(ctx context.Context, tenantID string, from, to time.Time, limit int) ([]Conversation, error)
}

// ConversationReaderOf returns the reader behind store's write fences.
func ConversationReaderOf(store Store) (ConversationReader, bool) {
	reader, ok := unfenced(store).(ConversationReader)
	return reader, ok
}

// conversationSQL groups the tenant's flows by conversation. FINAL collapses
// redelivered duplicates before the count and sum (CORRECT-003).
func conversationSQL(table string, limit int) string {
	return fmt.Sprintf(`SELECT src_addr AS s, dst_addr AS d, dst_port AS p, count() AS n, `+
		`sum(if(bytes_scaled = 0, bytes, bytes_scaled)) AS b, `+
		`toUnixTimestamp64Milli(min(ts)) AS f, toUnixTimestamp64Milli(max(ts)) AS l `+
		`FROM %s FINAL WHERE tenant_id={tenant:String} AND ts >= {since:DateTime64(3)} AND ts < {until:DateTime64(3)} `+
		`GROUP BY s, d, p ORDER BY f ASC, s ASC, d ASC, p ASC LIMIT %d`, table, limit+1)
}

// Conversations runs the grouping in ClickHouse, on the tenant's routed store.
func (c *ClickHouse) Conversations(ctx context.Context, tenantID string, from, to time.Time, limit int) ([]Conversation, error) {
	if err := checkGroupedRead(tenantID, from, to, limit); err != nil {
		return nil, err
	}
	t, err := c.route(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	table, err := tableFor(t)
	if err != nil {
		return nil, err
	}
	rows, err := c.queryScoped(ctx, t, tenantID, conversationSQL(table, limit), chParams{
		"tenant": tenantID, "since": chTimeParam(from), "until": chTimeParam(to),
	})
	if err != nil {
		return nil, err
	}
	if len(rows) > limit {
		return nil, ErrGroupLimit
	}
	out := make([]Conversation, 0, len(rows))
	for _, r := range rows {
		out = append(out, Conversation{
			Src: chToString(r["s"]), Dst: chToString(r["d"]), DstPort: uint16(chToUint64(r["p"])),
			Flows: chToUint64(r["n"]), Bytes: chToUint64(r["b"]),
			First: time.UnixMilli(int64(chToUint64(r["f"]))).UTC(),
			Last:  time.UnixMilli(int64(chToUint64(r["l"]))).UTC(),
		})
	}
	return out, nil
}

// Conversations groups the in-memory rows the same way.
func (m *Memory) Conversations(_ context.Context, tenantID string, from, to time.Time, limit int) ([]Conversation, error) {
	if err := checkGroupedRead(tenantID, from, to, limit); err != nil {
		return nil, err
	}
	type key struct {
		src, dst string
		port     uint16
	}
	groups := map[key]*Conversation{}
	for _, r := range m.inWindow(tenantID, from, to) {
		if !r.TS.Before(to) {
			continue
		}
		k := key{src: r.SrcAddr, dst: r.DstAddr, port: r.DstPort}
		c, ok := groups[k]
		if !ok {
			if len(groups) == limit {
				return nil, ErrGroupLimit
			}
			c = &Conversation{Src: r.SrcAddr, Dst: r.DstAddr, DstPort: r.DstPort, First: r.TS.UTC(), Last: r.TS.UTC()}
			groups[k] = c
		}
		bytes := r.BytesScaled
		if bytes == 0 {
			bytes = r.Bytes
		}
		c.Flows++
		c.Bytes += bytes
		c.First = minTime(c.First, r.TS.UTC())
		c.Last = maxTime(c.Last, r.TS.UTC())
	}
	out := make([]Conversation, 0, len(groups))
	for _, c := range groups {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch {
		case !a.First.Equal(b.First):
			return a.First.Before(b.First)
		case a.Src != b.Src:
			return a.Src < b.Src
		case a.Dst != b.Dst:
			return a.Dst < b.Dst
		}
		return a.DstPort < b.DstPort
	})
	return out, nil
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
