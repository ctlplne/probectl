// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/metrics"
)

const (
	defaultSourceTimeout = 5 * time.Second
	defaultCacheTTL      = time.Hour
	degradedCacheTTL     = time.Minute
)

// managedSource pairs a registered source with its mutable health.
type managedSource struct {
	src    Source
	health Health
}

// Enricher runs an IP through every enabled source and merges the results,
// degrading gracefully: a source that is disabled, errors, times out, or panics
// is logged and skipped, and never fails the enrichment (a core path must not
// break because an external dataset is unavailable — S15 Done-when).
type Enricher struct {
	log     *slog.Logger
	timeout time.Duration
	cache   *cache
	names   networkNames

	mu         sync.Mutex
	sources    []*managedSource
	generation uint64 // moves when a source is switched or replaced: what was cached before is out of date
}

// Option configures an Enricher.
type Option func(*Enricher)

// withCacheTTL sets the enrichment cache TTL (0 disables caching).
func withCacheTTL(d time.Duration) Option { return func(e *Enricher) { e.cache.setTTL(d) } }

// WithCacheMaxEntries sets the hard entry cap for the shared enrichment cache.
// Non-positive values disable caching; callers normally keep the finite default.
func WithCacheMaxEntries(n int) Option { return func(e *Enricher) { e.cache.setMax(n) } }

// NewEnricher builds an Enricher. Register sources with Register.
func NewEnricher(log *slog.Logger, opts ...Option) *Enricher {
	if log == nil {
		log = slog.Default()
	}
	e := &Enricher{log: log, timeout: defaultSourceTimeout, cache: newCache(defaultCacheTTL)}
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// WithMetrics exposes aggregate cache metrics. The cache is shared and
// tenant-agnostic, so these are process/cache metrics with no tenant labels.
func (en *Enricher) WithMetrics(reg *metrics.Registry) *Enricher {
	en.cache.withMetrics(reg)
	return en
}

// CachedEntries is how many addresses were looked up and are still remembered.
func (en *Enricher) CachedEntries() int { return en.cache.len() }

// cacheStats returns aggregate cache behavior for tests and diagnostics.
func (en *Enricher) cacheStats() CacheStats { return en.cache.stats() }

// Register adds a source (enabled by default). Sources run in registration order,
// so an ASN-providing source (Team Cymru) should be registered before one that
// keys on the ASN (PeeringDB).
func (en *Enricher) Register(s Source) {
	en.mu.Lock()
	defer en.mu.Unlock()
	en.sources = append(en.sources, &managedSource{
		src:    s,
		health: Health{Enabled: true, Status: "ok"},
	})
}

// RegisterUnavailable registers a source the operator configured but whose
// backing data could not be loaded (e.g. a GeoLite2 .mmdb path that does not
// exist). The source is never invoked — it costs nothing per lookup and cannot
// spam degradation warnings — but it appears in Status() with the load error,
// so a configured-but-broken source is visible instead of silently absent.
func (en *Enricher) RegisterUnavailable(s Source, reason error) {
	en.mu.Lock()
	defer en.mu.Unlock()
	en.sources = append(en.sources, &managedSource{
		src:    s,
		health: Health{Enabled: false, Status: "unavailable", LastError: reason.Error()},
	})
}

// SetEnabled turns a source on or off by name while the server runs (a public
// source its administrator switches, an AUP restriction, a flapping upstream).
// A disabled source is skipped, not removed, and nothing it is asked leaves the
// server. What was looked up before the switch is forgotten.
func (en *Enricher) SetEnabled(name string, enabled bool) {
	en.mu.Lock()
	defer en.mu.Unlock()
	for _, ms := range en.sources {
		if ms.src.Descriptor().Name == name {
			ms.health.Enabled = enabled
			if !enabled {
				ms.health.Status = "disabled"
			} else if ms.health.Status == "disabled" {
				ms.health.Status = "ok"
			}
			en.generation++
			en.cache.clear()
			return
		}
	}
}

// Enabled reports whether the named source is on.
func (en *Enricher) Enabled(name string) bool {
	en.mu.Lock()
	defer en.mu.Unlock()
	for _, ms := range en.sources {
		if ms.src.Descriptor().Name == name {
			return ms.health.Enabled
		}
	}
	return false
}

// Active reports whether any source has something to say. An enricher whose sources
// are all off answers every lookup with nothing, and asks nobody. A source that is
// wanted but could not be loaded counts: its answer is that it is unavailable.
func (en *Enricher) Active() bool {
	if en == nil {
		return false
	}
	en.mu.Lock()
	defer en.mu.Unlock()
	return en.activeLocked()
}

func (en *Enricher) activeLocked() bool {
	for _, ms := range en.sources {
		if ms.health.Enabled || ms.health.Status == "unavailable" {
			return true
		}
	}
	return false
}

// Generation moves each time a source is switched or replaced, so that a caller with
// a cache of its own knows when to drop it.
func (en *Enricher) Generation() uint64 {
	en.mu.Lock()
	defer en.mu.Unlock()
	return en.generation
}

// NamesNetworks reports whether a source that says which network an address belongs to
// is on.
func (en *Enricher) NamesNetworks() bool {
	if en == nil {
		return false
	}
	en.mu.Lock()
	defer en.mu.Unlock()
	for _, ms := range en.sources {
		if kind := ms.src.Descriptor().Kind; ms.health.Enabled && (kind == KindASN || kind == KindGeo) {
			return true
		}
	}
	return false
}

// SourceStatus is a source's descriptor + current health — the OpenDataSource
// "AUP/health matrix" surfaced to operators.
type SourceStatus struct {
	Descriptor Descriptor
	Health     Health
}

// Status returns the current descriptor + health of every registered source.
func (en *Enricher) Status() []SourceStatus {
	en.mu.Lock()
	defer en.mu.Unlock()
	out := make([]SourceStatus, 0, len(en.sources))
	for _, ms := range en.sources {
		health := ms.health
		if source, ok := ms.src.(*RPKIVRPs); ok && health.Enabled {
			if err := source.availability(time.Now()); err != nil {
				health.Status, health.LastError = "unavailable", err.Error()
			}
		}
		if source, ok := ms.src.(*PeeringDBIXPrefixes); ok && health.Enabled {
			if err := source.availability(time.Now()); err != nil {
				health.Status, health.LastError = "unavailable", err.Error()
			}
		}
		if source, ok := ms.src.(*ServiceRanges); ok && health.Enabled {
			if err := source.availability(time.Now()); err != nil {
				health.Status, health.LastError = "unavailable", err.Error()
			}
		}
		out = append(out, SourceStatus{Descriptor: ms.src.Descriptor(), Health: health})
	}
	return out
}

// Enrich annotates ip with every enabled source's context. It returns an error
// only for an unparseable IP; a source failure degrades to a partial result.
func (en *Enricher) Enrich(ctx context.Context, ip string) (Enrichment, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return Enrichment{IP: ip}, fmt.Errorf("opendata: invalid ip %q: %w", ip, err)
	}
	en.mu.Lock()
	active, generation := en.activeLocked(), en.generation
	snapshot := append([]*managedSource(nil), en.sources...)
	en.mu.Unlock()
	if !active {
		return Enrichment{IP: ip}, nil
	}
	if cached, ok := en.cache.get(ip); ok {
		return en.withCurrentServices(ctx, addr, cached), nil
	}

	e := Enrichment{IP: ip}
	degraded := false
	for _, ms := range snapshot {
		if !en.enabled(ms) {
			continue
		}
		serr := en.runSource(ctx, ms.src, addr, &e)
		en.recordHealth(ms, ms.src.Descriptor().Name, serr)
		if serr != nil {
			degraded = true
		}
	}

	switch {
	case en.Generation() != generation: // a source was switched meanwhile: this answer is not worth keeping
	case degraded:
		en.cache.putWithTTL(ip, e, degradedCacheTTL)
	default:
		en.cache.put(ip, e)
	}
	return en.withCurrentServices(ctx, addr, e), nil
}

func (en *Enricher) enabled(ms *managedSource) bool {
	en.mu.Lock()
	defer en.mu.Unlock()
	return ms.health.Enabled
}

// runSource invokes one source under a timeout, converting a panic into an error
// so a misbehaving plugin can never crash enrichment (defense in depth).
func (en *Enricher) runSource(ctx context.Context, s Source, addr netip.Addr, e *Enrichment) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("source panicked: %v", r)
		}
	}()
	sctx, cancel := context.WithTimeout(ctx, en.timeout)
	defer cancel()
	return s.Enrich(sctx, addr, e)
}

func (en *Enricher) recordHealth(ms *managedSource, name string, err error) {
	en.mu.Lock()
	defer en.mu.Unlock()
	if err != nil {
		ms.health.Status = "degraded"
		ms.health.LastError = err.Error()
		en.log.Warn("opendata source degraded; skipping",
			"source", name, "error", err)
		return
	}
	ms.health.Status = "ok"
	ms.health.LastError = ""
	ms.health.LastSuccess = time.Now()
}
