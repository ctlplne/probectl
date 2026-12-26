// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A page that is open, a screen on a wall and a Grafana board ask for the same few things again and again: a board
// alone wrote some 20,000 records a day, which nobody can read and which no server removes that exports nothing. The
// first read is recorded before it is answered, like every other. When the same person or token asks on the same route
// from the same place again within the window, the read is counted, and the count is recorded with the next record, or
// as soon as the window is over. So the trail misses no read, and says one thing once. The first record says until when
// repeats are counted: should the process die before it could write a count, the trail still says that there may be more.
const (
	readWindow       = 10 * time.Minute
	screenReadWindow = time.Hour
	maxReadRuns      = 20_000 // beyond that, every read is recorded by itself
)

// readRun is a read that was recorded, and how often it was repeated since.
type readRun struct {
	began, last                   time.Time
	window                        time.Duration
	more                          int
	tenant, actor, action, target string
	data                          map[string]any
}

type repeatedReads struct {
	mu   sync.Mutex
	runs map[string]*readRun
	// closed is set when the server stops: nobody would record a count any more.
	closed bool
}

// count adds a read to its run. It says no when the read has to be recorded, and how many reads that record has to tell
// of besides its own.
func (m *repeatedReads) count(key string, now time.Time) (since int, counted bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	run := m.runs[key]
	switch {
	case run == nil || m.closed:
		return 0, false
	case now.Sub(run.began) < run.window:
		run.more, run.last = run.more+1, now
		return 0, true
	default:
		since, run.more = run.more, 0
		return since, false
	}
}

// recorded begins a run after its first record. What another request counted meanwhile stays counted.
func (m *repeatedReads) recorded(key string, run readRun) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.runs == nil {
		m.runs = map[string]*readRun{}
	}
	old, known := m.runs[key]
	if known {
		run.more += old.more
		if old.last.After(run.last) {
			run.last = old.last
		}
	}
	if known || len(m.runs) < maxReadRuns {
		m.runs[key] = &run
	}
}

// notRecorded gives back what a record should have told of.
func (m *repeatedReads) notRecorded(key string, since int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if run := m.runs[key]; run != nil {
		run.more += since
	}
}

// over takes the runs whose window is over, or all of them.
func (m *repeatedReads) over(now time.Time, all bool) map[string]readRun {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]readRun{}
	m.closed = m.closed || all
	for key, run := range m.runs {
		if !all && now.Sub(run.began) < run.window {
			continue
		}
		if run.more > 0 {
			out[key] = *run
		}
		delete(m.runs, key)
	}
	return out
}

// readRunOf says whether a read may be counted instead of recorded, and what makes it the same as another one: who asks,
// with what, from where, and for which route. Exports, changes and everything that acts are always recorded.
func (s *Server) readRunOf(r *http.Request, p auditRoutePolicy, data map[string]any, now time.Time) (string, readRun, bool) {
	who := auth.PrincipalFrom(r.Context())
	if p.Facet != auditFacetSensitiveRead || r.Method != http.MethodGet || who == nil || who.TenantID == "" {
		return "", readRun{}, false
	}
	run := readRun{began: now, window: readWindow, tenant: who.TenantID, actor: auditActor(r), action: p.Action, target: p.Target, data: data}
	if who.Screen != "" {
		run.window = screenReadWindow
	}
	key := strings.Join([]string{run.tenant, run.actor, who.UserID, who.CredentialID, who.Screen, run.action, run.target, fmt.Sprint(data["ip"]), fmt.Sprint(data["user_agent"])}, "\x00")
	return key, run, true
}

// closeReadRuns records the counts that no later record told of. What cannot be written now is tried again.
func (s *Server) closeReadRuns(ctx context.Context, all bool) {
	for key, run := range s.repeatedReads.over(time.Now(), all) {
		data := maps.Clone(run.data)
		delete(data, "request_id") // that of the first read, which has its own record
		delete(data, "repeats_counted_until")
		data["reads_since_last_record"], data["last_read_at"] = run.more, run.last.UTC().Format(time.RFC3339)
		var err error
		if s.routeAuditReplay != nil {
			err = s.routeAuditReplay(ctx, run.tenant, run.actor, run.action, run.target, data)
		} else if s.pool != nil {
			err = s.inTenantID(ctx, run.tenant, func(ctx context.Context, sc tenancy.Scope) error {
				_, err := audit.TenantAppend(ctx, sc, run.actor, run.action, run.target, data)
				return err
			})
		}
		if err != nil {
			s.log.Warn("the number of repeated reads could not be recorded yet", "tenant_id", run.tenant, "action", run.action, "error", err)
			s.repeatedReads.recorded(key, run)
		}
	}
}
