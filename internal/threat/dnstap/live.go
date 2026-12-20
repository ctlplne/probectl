// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package dnstap

import (
	"sort"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// DefaultLiveGrace is how long after a minute ends the live reducer waits
// for frames still in flight before it publishes the minute.
const DefaultLiveGrace = 5 * time.Second

// liveClockSkew bounds how far a frame's own clock may sit from the
// listener's: further than this, the frame is counted outside any minute.
const liveClockSkew = time.Hour

type liveMinute struct {
	frames, responses, nameErrors, serverFailures, truncated uint64
}

// LiveReducer turns a resolver's live dnstap stream into the same reduced
// minutes a closed file gives. A minute is published once it has ended and
// the grace for frames in flight has passed, if anything observed it: a frame,
// or a stream connected during it (so a quiet connected minute is published as
// zero). A minute nothing observed breaks the run of consecutive minutes. A
// frame for a minute already published, or with an implausible clock, is
// counted outside. Only counts are kept; no name, address or payload.
type LiveReducer struct {
	mu        sync.Mutex
	grace     time.Duration
	streams   int
	minutes   map[time.Time]*liveMinute
	published time.Time
	// Frames, and selected client responses among them, outside any minute.
	outsideFrames, outside uint64
}

func NewLiveReducer(grace time.Duration) *LiveReducer {
	if grace <= 0 {
		grace = DefaultLiveGrace
	}
	return &LiveReducer{grace: grace, minutes: map[time.Time]*liveMinute{}}
}

// StreamOpened and StreamClosed bracket one resolver connection.
func (r *LiveReducer) StreamOpened(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.streams++
	r.observed(now)
}

func (r *LiveReducer) StreamClosed(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observed(now)
	if r.streams > 0 {
		r.streams--
	}
}

// observed returns the minute holding at, or nil when it is already published.
func (r *LiveReducer) observed(at time.Time) *liveMinute {
	start := at.UTC().Truncate(ResolverInterval)
	if start.Before(r.published) {
		return nil
	}
	m := r.minutes[start]
	if m == nil {
		m = &liveMinute{}
		r.minutes[start] = m
	}
	return m
}

// Observe counts one frame. A client response counts in the minute of its own
// response time; any other frame in the minute it arrived.
func (r *LiveReducer) Observe(o ResolverObservation, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	at := now
	if o.Selected {
		at = o.ObservedAt
	}
	var m *liveMinute
	if !at.After(now.Add(r.grace)) && !at.Before(now.Add(-liveClockSkew)) {
		m = r.observed(at)
	}
	if m == nil {
		r.outsideFrames++
		if o.Selected {
			r.outside++
		}
		return
	}
	m.frames++
	if !o.Selected {
		return
	}
	m.responses++
	switch o.ResponseCode {
	case dns.RcodeNameError:
		m.nameErrors++
	case dns.RcodeServerFailure:
		m.serverFailures++
	}
	if o.Truncated {
		m.truncated++
	}
}

// publish reduces a minute to its published counts. A minute above the most
// one interval says is published at that ceiling with every count scaled by
// the same factor, so each stays a lower bound and each share is what was
// observed: a flood is still measured, never refused.
func (m *liveMinute) publish(start time.Time) (ResolverIntervalCounts, uint64) {
	scale := func(v uint64) uint32 {
		if m.responses <= MaximumCaptureFrames {
			return uint32(v)
		}
		return uint32(v * MaximumCaptureFrames / m.responses)
	}
	counts := ResolverIntervalCounts{From: start, To: start.Add(ResolverInterval), Responses: scale(m.responses),
		NameErrors: scale(m.nameErrors), ServerFailure: scale(m.serverFailures), Truncated: scale(m.truncated)}
	frames := min(m.frames, MaximumCaptureFrames)
	return counts, max(frames, uint64(counts.Responses))
}

// Close publishes every minute that has ended, oldest first, as captures of
// consecutive minutes within a capture's limits. While a stream is open, now
// marks the current minute observed.
func (r *LiveReducer) Close(now time.Time) []ClosedCapture {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.streams > 0 {
		r.observed(now)
	}
	var done []time.Time
	for start := range r.minutes {
		if !start.Add(ResolverInterval + r.grace).After(now) {
			done = append(done, start)
		}
	}
	sort.Slice(done, func(i, j int) bool { return done[i].Before(done[j]) })
	var out []ClosedCapture
	for _, start := range done {
		interval, frames := r.minutes[start].publish(start)
		delete(r.minutes, start)
		if n := len(out); n == 0 || !out[n-1].Intervals[len(out[n-1].Intervals)-1].To.Equal(start) ||
			len(out[n-1].Intervals) == MaximumCaptureIntervals || uint64(out[n-1].Frames)+frames > MaximumCaptureFrames {
			out = append(out, ClosedCapture{})
		}
		c := &out[len(out)-1]
		c.Intervals = append(c.Intervals, interval)
		c.Frames += uint32(frames)
		c.Selected += interval.Responses
		r.published = start.Add(ResolverInterval)
	}
	if n := len(out); n > 0 && r.outsideFrames > 0 {
		c := &out[n-1]
		room := uint64(MaximumCaptureFrames - c.Frames)
		frames := min(r.outsideFrames, room)
		c.Frames += uint32(frames)
		c.Outside += uint32(min(r.outside, frames))
		r.outsideFrames, r.outside = 0, 0
	}
	return out
}
