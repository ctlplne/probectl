// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"
)

// PairHour is one tenant's scaled bytes between two addresses in one UTC
// hour. The cost engine rebuilds its totals from these after a restart
// (FX-48, F41).
type PairHour struct {
	Src   string
	Dst   string
	Hour  time.Time
	Bytes uint64
}

// ErrGroupLimit refuses a grouped restore read that matches more groups than
// its limit, so a caller never takes a truncated read for a complete one.
var ErrGroupLimit = errors.New("flowstore: more groups than the read allows")

// PairHourReader reads one tenant's flows dated in [from, to) as scaled bytes
// per source, destination and UTC hour, oldest hour first. What several routers
// in a row reported counts once. A flow with no
// scaled bytes counts its raw bytes, as the live cost path does. The read is
// scoped to the tenant in storage.
type PairHourReader interface {
	PairHours(ctx context.Context, tenantID string, from, to time.Time, limit int) ([]PairHour, error)
}

// PairHourReaderOf returns the reader behind store's write fences.
func PairHourReaderOf(store Store) (PairHourReader, bool) {
	reader, ok := unfenced(store).(PairHourReader)
	return reader, ok
}

// unfenced is the backend behind store's write fences.
func unfenced(store Store) Store {
	for {
		switch current := store.(type) {
		case *writeFencedStore:
			store = current.next
		case *subjectDeletingWriteFencedStore:
			store = current.next
		default:
			return store
		}
	}
}

// checkGroupedRead refuses an unscoped, empty or unbounded grouped read.
func checkGroupedRead(tenantID string, from, to time.Time, limit int) error {
	switch {
	case tenantID == "":
		return ErrNoTenant
	case !from.Before(to):
		return errors.New("flowstore: a grouped read needs from before to")
	case limit <= 0:
		return ErrGroupLimit
	}
	return nil
}

const pairHourWindowSQL = "tenant_id={tenant:String} AND ts >= {since:DateTime64(3)} AND ts < {until:DateTime64(3)}"

// pairHourSQL groups the tenant's flows by source, destination and hour.
// FINAL collapses redelivered duplicates before the sum (CORRECT-003). once,
// if it is not empty, leaves out what another router in a row has reported.
func pairHourSQL(table string, limit int, once string) string {
	if once != "" {
		once = " AND " + once
	}
	return fmt.Sprintf(`SELECT src_addr AS s, dst_addr AS d, toUnixTimestamp(toStartOfHour(ts, 'UTC')) AS h, `+
		`sum(if(bytes_scaled = 0, bytes, bytes_scaled)) AS b `+
		`FROM %s FINAL WHERE %s%s `+
		`GROUP BY s, d, h HAVING b > 0 ORDER BY h ASC, s ASC, d ASC LIMIT %d`, table, pairHourWindowSQL, once, limit+1)
}

// PairHours runs the grouping in ClickHouse, on the tenant's routed store.
func (c *ClickHouse) PairHours(ctx context.Context, tenantID string, from, to time.Time, limit int) ([]PairHour, error) {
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
	seen, err := c.routersIn(ctx, t, tenantID, table, from, to)
	if err != nil {
		return nil, err
	}
	once := ""
	if len(seen.row) != 0 {
		once = seen.onceSQL(seen.row, table, pairHourWindowSQL, onceStep(to.Sub(from)))
	}
	rows, err := c.queryScoped(ctx, t, tenantID, pairHourSQL(table, limit, once), chParams{
		"tenant": tenantID, "since": chTimeParam(from), "until": chTimeParam(to),
	})
	if err != nil {
		return nil, err
	}
	if len(rows) > limit {
		return nil, ErrGroupLimit
	}
	out := make([]PairHour, 0, len(rows))
	for _, r := range rows {
		out = append(out, PairHour{
			Src: chToString(r["s"]), Dst: chToString(r["d"]),
			Hour:  time.Unix(int64(chToUint64(r["h"])), 0).UTC(),
			Bytes: chToUint64(r["b"]),
		})
	}
	return out, nil
}

// PairHours groups the in-memory rows the same way.
func (m *Memory) PairHours(_ context.Context, tenantID string, from, to time.Time, limit int) ([]PairHour, error) {
	if err := checkGroupedRead(tenantID, from, to, limit); err != nil {
		return nil, err
	}
	type key struct {
		src, dst string
		hour     int64
	}
	groups := map[key]uint64{}
	window := m.inWindow(tenantID, from, to)
	again := seenElsewhere(window, routersInARow(window), onceStep(to.Sub(from)))
	for i, r := range window {
		if again[i] || !r.TS.Before(to) {
			continue
		}
		bytes := r.BytesScaled
		if bytes == 0 {
			bytes = r.Bytes
		}
		if bytes == 0 {
			continue
		}
		k := key{src: r.SrcAddr, dst: r.DstAddr, hour: r.TS.UTC().Truncate(time.Hour).Unix()}
		if _, ok := groups[k]; !ok && len(groups) == limit {
			return nil, ErrGroupLimit
		}
		groups[k] += bytes
	}
	out := make([]PairHour, 0, len(groups))
	for k, bytes := range groups {
		out = append(out, PairHour{Src: k.src, Dst: k.dst, Hour: time.Unix(k.hour, 0).UTC(), Bytes: bytes})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if !a.Hour.Equal(b.Hour) {
			return a.Hour.Before(b.Hour)
		}
		if a.Src != b.Src {
			return a.Src < b.Src
		}
		return a.Dst < b.Dst
	})
	return out, nil
}
