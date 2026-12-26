// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// OnceLive says of each flow that comes in whether it counts, for those who add up the stream and not the store:
// what a month costs, and what it emits. It goes by the same rule. Of the routers in a row, the first one that
// speaks of a pair of addresses keeps the word, until it falls silent or another one turns out to see much more.
type OnceLive struct {
	store   Store
	log     *slog.Logger
	mu      sync.Mutex
	tenants map[string]*onceTenant
}

type onceTenant struct {
	row     inARow
	asked   time.Time
	asking  bool
	now     map[addressPair]*oncePair
	before  map[addressPair]*oncePair // what was not spoken of since the last turn goes with the next one
	turned  time.Time
	learned bool
}

type oncePair struct {
	speakers   []onceSpeaker // routers that share the load all speak
	challenger onceSpeaker
}

type onceSpeaker struct {
	who     reporter
	last    time.Time
	bytes   uint64
	reports int
}

const (
	onceSilence  = 3 * time.Minute // a router tells of a flow once a minute as a rule
	onceEvidence = 10              // so many reports it takes to see that another router sees more
	onceAskEvery = 5 * time.Minute
	onceTurn     = 30 * time.Minute
	oncePairs    = 1 << 19 // a tenant's address pairs in one turn, before the turn comes early
)

// routersInARowReader is a store that can say which routers stand in a row.
type routersInARowReader interface {
	inARowBetween(ctx context.Context, tenant string, since, until time.Time) (inARow, error)
}

// NewOnceLive returns nil, which counts everything, for a store that cannot tell.
func NewOnceLive(store Store, log *slog.Logger) *OnceLive {
	if store == nil {
		return nil
	}
	if _, ok := unfenced(store).(routersInARowReader); !ok {
		return nil
	}
	return &OnceLive{store: store, log: log, tenants: map[string]*onceTenant{}}
}

// Counts says whether this record of a flow counts, or another router in the same row has told it.
func (l *OnceLive) Counts(ctx context.Context, tenant, src, dst, exporter, agent string, bytes uint64, at time.Time) bool {
	if l == nil || exporter == "" || src == "" || dst == "" {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.tenants[tenant]
	if t == nil {
		t = &onceTenant{now: map[addressPair]*oncePair{}, turned: time.Now()}
		l.tenants[tenant] = t
	}
	l.learn(ctx, tenant, t)
	if len(t.row) == 0 {
		return true
	}
	if now := time.Now(); now.Sub(t.turned) > onceTurn || len(t.now) >= oncePairs {
		t.before, t.now, t.turned = t.now, map[addressPair]*oncePair{}, now
	}
	key := addressPair{src, dst}
	pair := t.now[key]
	if pair == nil {
		if pair = t.before[key]; pair == nil {
			pair = &oncePair{}
		}
		t.now[key] = pair
	}
	return pair.counts(reporter{exporter, agent}, bytes, at, t.row)
}

func (p *oncePair) counts(who reporter, bytes uint64, at time.Time, row inARow) bool {
	if i := slices.IndexFunc(p.speakers, func(s onceSpeaker) bool { return s.who == who }); i >= 0 {
		p.speakers[i].bytes += bytes
		if at.After(p.speakers[i].last) {
			p.speakers[i].last = at
		}
		return true
	}
	me := onceSpeaker{who, at, bytes, 1}
	i := slices.IndexFunc(p.speakers, func(s onceSpeaker) bool { return row[[2]reporter{who, s.who}] })
	if i < 0 {
		p.speakers = append(p.speakers, me)
		return true
	}
	speaker := &p.speakers[i]
	if at.Sub(speaker.last) > onceSilence {
		*speaker = me
		return true
	}
	if p.challenger.who != who {
		p.challenger, speaker.bytes = onceSpeaker{who: who}, 0 // both start from nothing
		return false
	}
	p.challenger.bytes += bytes
	p.challenger.reports++
	if p.challenger.reports < onceEvidence || p.challenger.bytes/2 <= speaker.bytes {
		return false
	}
	p.challenger, *speaker = onceSpeaker{}, me
	return true
}

// learn asks the store now and then which routers stand in a row. Only the very first time does the stream wait.
func (l *OnceLive) learn(ctx context.Context, tenant string, t *onceTenant) {
	wait := onceAskEvery
	if len(t.row) == 0 {
		wait = time.Minute // perhaps the second router was connected a moment ago
	}
	if t.asking || time.Since(t.asked) < wait {
		return
	}
	ask := func(ctx context.Context) (inARow, error) {
		until := time.Now()
		return unfenced(l.store).(routersInARowReader).inARowBetween(ctx, tenant, until.Add(-time.Hour), until)
	}
	t.asked = time.Now()
	if !t.learned {
		row, err := ask(ctx)
		if err != nil {
			l.log.Warn("which routers stand in a row is not known yet; their traffic counts for each of them", "tenant_id", tenant, "error", err.Error())
			return
		}
		t.row, t.learned = row, true
		return
	}
	t.asking = true
	go func() {
		row, err := ask(context.WithoutCancel(ctx))
		l.mu.Lock()
		defer l.mu.Unlock()
		t.asking = false
		if err != nil {
			l.log.Warn("which routers stand in a row could not be asked; the last answer stays", "tenant_id", tenant, "error", err.Error())
			return
		}
		t.row = row
	}()
}

func (m *Memory) inARowBetween(_ context.Context, tenant string, since, until time.Time) (inARow, error) {
	return routersInARow(m.inWindow(tenant, since, until)), nil
}

func (c *ClickHouse) inARowBetween(ctx context.Context, tenant string, since, until time.Time) (inARow, error) {
	t, err := c.route(ctx, tenant)
	if err != nil {
		return nil, err
	}
	table, err := tableFor(t)
	if err != nil {
		return nil, err
	}
	seen, err := c.routersIn(ctx, t, tenant, table, since, until)
	if err != nil {
		return nil, err
	}
	return seen.row, nil
}
