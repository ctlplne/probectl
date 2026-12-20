// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pathstore

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/ctlplne/probectl/internal/path"
)

// ErrNoTenant refuses any tenant-owned path operation without an outer tenant
// scope. Stores return no data rather than falling back to an unscoped query.
var ErrNoTenant = errors.New("pathstore: tenant_id is required (refusing an unscoped query)")

// Snapshot is one immutable path-discovery round. ID is random and opaque; it
// is never sufficient authorization because every read is also constrained by
// tenant_id and target in the store.
type Snapshot struct {
	ID                   string     `json:"id"`
	TestID               string     `json:"-"` // tenant-owned test that started this round; empty for older rounds
	ObservedAt           time.Time  `json:"observed_at"`
	CompletedAt          *time.Time `json:"completed_at,omitempty"`
	Path                 path.Path  `json:"path"`
	TrustedDiscoveryTime bool       `json:"-"` // captured from the binding database before tracing
}

// HistoryQuery bounds a snapshot read. IDs are used by stable shared views;
// when present they select only those exact rounds and supersede the time range.
type HistoryQuery struct {
	From  time.Time
	To    time.Time
	Limit int
	IDs   []string
	// TestID restricts every query to rounds started by that test, including
	// exact-ID queries. An unknown origin cannot match a named test.
	TestID string
	// MaxBytes selects a complete operation-local read instead of a browser
	// page. Positive admission returns every matching retained round or an
	// error, never a plausible prefix. Zero retains the paged API behavior.
	MaxBytes int64
	// PersistedOnly reads stored rounds without flushing the shared write batch.
	// Use it when the caller already holds a tenant database transaction.
	PersistedOnly bool
}

type discoveryStartedAtKey struct{}
type discoveryCompletedAtKey struct{}
type discoveryRoundIDKey struct{}
type discoveryTestIDKey struct{}

// WithDiscoveryTest records the test resolved by the server before tracing.
// It supplies storage provenance, never authority to read the test or path.
func WithDiscoveryTest(ctx context.Context, testID string) context.Context {
	return context.WithValue(ctx, discoveryTestIDKey{}, testID)
}

func discoveryTestID(ctx context.Context) string {
	id, _ := ctx.Value(discoveryTestIDKey{}).(string)
	return id
}

// NewDiscoveryRound assigns a server-owned ID before persistence so a change
// event can cite the exact retained round, even when Save is batched.
func NewDiscoveryRound(ctx context.Context) (context.Context, string, error) {
	id, err := randomID()
	if err != nil {
		return ctx, "", err
	}
	return context.WithValue(ctx, discoveryRoundIDKey{}, id), id, nil
}

func discoveryRoundID(ctx context.Context) string {
	id, _ := ctx.Value(discoveryRoundIDKey{}).(string)
	return id
}

// WithDiscoveryCompletedAt carries the server's database-clock reading after
// tracing. Absence stays unknown; neither a flush clock nor start implies it.
func WithDiscoveryCompletedAt(ctx context.Context, completedAt time.Time) context.Context {
	return context.WithValue(ctx, discoveryCompletedAtKey{}, completedAt.UTC())
}

func discoveryCompletedAt(ctx context.Context) time.Time {
	value, _ := ctx.Value(discoveryCompletedAtKey{}).(time.Time)
	return value
}

func retainedCompletion(start time.Time, trusted bool, completed time.Time) *time.Time {
	if !trusted || completed.IsZero() || completed.Before(start) {
		return nil
	}
	value := completed.UTC()
	return &value
}

// WithDiscoveryStartedAt carries the control plane's PostgreSQL clock reading
// from before a trace began. Path/context bindings use that same clock, so a
// context assigned during a trace cannot authorize its earlier observations.
// This value is server-owned and is never parsed from a request payload.
func WithDiscoveryStartedAt(ctx context.Context, startedAt time.Time) context.Context {
	if startedAt.IsZero() {
		return ctx
	}
	return context.WithValue(ctx, discoveryStartedAtKey{}, startedAt.UTC())
}

type discoveryReceivedAtKey struct{}

// WithReceivedAt dates a round the control plane did not time itself, such as
// an agent's report (FX-47b), by the control plane's receipt clock: the round
// keeps an untrusted discovery time, and its observed time is exactly at, so
// the path change evaluation can find it again by that clock.
func WithReceivedAt(ctx context.Context, at time.Time) context.Context {
	if at.IsZero() {
		return ctx
	}
	return context.WithValue(ctx, discoveryReceivedAtKey{}, at.UTC())
}

func discoveryStartedAt(ctx context.Context) (time.Time, bool) {
	if startedAt, ok := ctx.Value(discoveryStartedAtKey{}).(time.Time); ok && !startedAt.IsZero() {
		return startedAt, true
	}
	if receivedAt, ok := ctx.Value(discoveryReceivedAtKey{}).(time.Time); ok && !receivedAt.IsZero() {
		return receivedAt, false
	}
	return time.Now().UTC(), false
}

// Store persists and serves discovered Paths, tenant-scoped.
type Store interface {
	Save(ctx context.Context, tenantID string, p *path.Path) error
	// Latest returns the most recently saved path to target for a tenant.
	Latest(ctx context.Context, tenantID, target string) (*path.Path, bool, error)
	// History returns newest-first immutable rounds for exactly one tenant and target.
	History(ctx context.Context, tenantID, target string, q HistoryQuery) ([]Snapshot, error)
	Close() error
}

// xNew builds a Store for the given mode. "memory" (or empty) is in-process;
// "clickhouse" writes to a ClickHouse HTTP endpoint at url (e.g.
// http://localhost:8123).
func xNew(mode, url string) (Store, error) { return NewRetained(mode, url, 0) }

// NewRetained is xNew plus the per-deployment retention TTL (SCALE-006;
// clickhouse mode only — the memory store is already window-bounded).
func NewRetained(mode, url string, retentionDays int) (Store, error) {
	return NewRetainedWithClient(mode, url, retentionDays, nil)
}

// NewRetainedWithClient is NewRetained with an optional hardened ClickHouse
// client. It keeps credentials out of URL userinfo while preserving the same
// storage-layer tenant enforcement and schema migration path.
func NewRetainedWithClient(mode, url string, retentionDays int, client *http.Client) (Store, error) {
	switch mode {
	case "", "memory":
		return NewMemory(), nil
	case "clickhouse":
		if url == "" {
			return nil, errors.New("pathstore: clickhouse mode requires PROBECTL_PATHSTORE_URL")
		}
		return NewClickHouseRetainedWithClient(url, retentionDays, client)
	default:
		return nil, fmt.Errorf("pathstore: unknown mode %q (want memory|clickhouse)", mode)
	}
}
