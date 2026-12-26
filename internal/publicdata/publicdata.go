// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package publicdata turns the shared public data sources on and off while the
// server runs.
//
// Every source is off until a person turns it on: the server's operator with a
// setting, or an administrator in the console of an install that hosts one tenant
// (docs/guardrails.md G7-2). The operator's setting wins. What a source fetches is
// shared: it is fetched once, holds nothing of a tenant's, and is applied inside
// each tenant's own scope.
package publicdata

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// Source is one kind of public data a person can turn on.
type Source string

const (
	// Networks says which network an address belongs to, and what that network is called.
	Networks Source = "networks"
	// Outages are the internet outages others have measured.
	Outages Source = "outages"
	// Routes are the routes that public route collectors see.
	Routes Source = "routes"
	// RouteOrigins is the signed list of which network may announce which addresses.
	RouteOrigins Source = "route-origins"
	// Threats are addresses and names known from attacks.
	Threats Source = "threats"
)

// Sources lists every source, in the order people meet them.
func Sources() []Source { return []Source{Networks, Outages, Routes, RouteOrigins, Threats} }

// Known reports whether name is a source.
func Known(name string) bool { return slices.Contains(Sources(), Source(name)) }

// Switch is one source's state. The loop that fetches the source follows it.
type Switch struct {
	mu      sync.Mutex
	on      bool
	changed chan struct{}
}

// NewSwitch returns a switch in the given state.
func NewSwitch(on bool) *Switch { return &Switch{on: on, changed: make(chan struct{})} }

// On reports whether the source is on. A nil switch is off.
func (s *Switch) On() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.on
}

func (s *Switch) state() (bool, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.on, s.changed
}

// Set turns the source on or off and wakes its loop.
func (s *Switch) Set(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.on != on {
		s.on = on
		close(s.changed)
		s.changed = make(chan struct{})
	}
}

// Loop calls refresh as soon as the source is on and then at every interval. When the
// source goes off, it calls forget, and whatever refresh was doing is canceled.
func (s *Switch) Loop(ctx context.Context, interval time.Duration, refresh func(context.Context), forget func()) error {
	for {
		on, changed := s.state()
		if on {
			s.while(ctx, changed, interval, refresh)
			if on, _ = s.state(); !on && ctx.Err() == nil {
				forget()
			}
			if ctx.Err() == nil {
				continue
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

// while refreshes until the switch changes or the server stops.
func (s *Switch) while(ctx context.Context, changed <-chan struct{}, interval time.Duration, refresh func(context.Context)) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		select {
		case <-changed:
			stop()
		case <-ctx.Done():
		}
	}()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for ctx.Err() == nil {
		refresh(ctx)
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
}

// Health is how a source that is on is doing.
type Health struct {
	Status      string    // "starting", "ok" or "failed"
	LastSuccess time.Time // when it last brought something
	Detail      string    // why it failed, or what it waits for
	Items       int64     // how much it holds: networks named, outages, signed origins, addresses
	OwnFile     bool      // it is read from a file of the operator, and nothing is fetched
}

// Choice is what someone chose in the console.
type Choice struct {
	Source  Source
	On      bool
	By      string
	Changed time.Time
}

// Board holds every source's switch and what decides it.
type Board struct {
	switches map[Source]*Switch
	fixed    map[Source]bool // the operator's setting; it wins over the console
	health   map[Source]func() Health
	choices  func(context.Context) ([]Choice, error)
	log      *slog.Logger

	mu     sync.Mutex
	chosen map[Source]Choice
}

// NewBoard starts with every source off, except those that the operator's settings turn on.
// fixed holds a source only if a setting names it, whichever way. choices reads what was
// chosen in the console; nil leaves every source to the settings.
func NewBoard(fixed map[Source]bool, choices func(context.Context) ([]Choice, error), log *slog.Logger) *Board {
	if log == nil {
		log = slog.Default()
	}
	b := &Board{switches: map[Source]*Switch{}, fixed: fixed, health: map[Source]func() Health{}, choices: choices, log: log, chosen: map[Source]Choice{}}
	for _, source := range Sources() {
		b.switches[source] = NewSwitch(fixed[source])
	}
	return b
}

// Switch returns a source's switch.
func (b *Board) Switch(source Source) *Switch {
	if b == nil {
		return nil
	}
	return b.switches[source]
}

// Watch tells the board how to ask a source for its health.
func (b *Board) Watch(source Source, health func() Health) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.health[source] = health
}

// State is a source as the console shows it.
type State struct {
	Source Source
	On     bool
	// Fixed says that a server setting decides, so the console cannot change it.
	Fixed  bool
	Choice Choice // zero when nobody chose
	Health Health // zero when the source is off
}

// States lists every source.
func (b *Board) States() []State {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]State, 0, len(b.switches))
	for _, source := range Sources() {
		_, fixed := b.fixed[source]
		state := State{Source: source, On: b.switches[source].On(), Fixed: fixed, Choice: b.chosen[source]}
		if ask := b.health[source]; state.On && ask != nil {
			state.Health = ask()
		}
		out = append(out, state)
	}
	return out
}

// Fixed reports whether a server setting decides this source.
func (b *Board) Fixed(source Source) bool {
	_, fixed := b.fixed[source]
	return fixed
}

// Apply reads what was chosen in the console and sets the switches. If the choices cannot be
// read, every source keeps the state it has.
func (b *Board) Apply(ctx context.Context) error {
	if b.choices == nil {
		return nil
	}
	choices, err := b.choices(ctx)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.chosen = map[Source]Choice{}
	for _, choice := range choices {
		if Known(string(choice.Source)) {
			b.chosen[choice.Source] = choice
		}
	}
	for _, source := range Sources() {
		if _, fixed := b.fixed[source]; fixed {
			continue
		}
		on := b.chosen[source].On
		if s := b.switches[source]; s.On() != on {
			b.log.Info("public data source switched in the console", "source", string(source), "on", on)
			s.Set(on)
		}
	}
	return nil
}

// Run follows the choices while the server runs, so that a replica learns what was chosen
// at another one.
func (b *Board) Run(ctx context.Context, every time.Duration) error {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		if err := b.Apply(ctx); err != nil && ctx.Err() == nil {
			b.log.Warn("public data choices could not be read; every source keeps its state", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
