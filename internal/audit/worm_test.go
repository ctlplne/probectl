// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package audit

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/objectstore"
)

// TestWormExporterRefusesEmptyKey: KEYS-004. The production constructors must
// REFUSE an empty signing key rather than mint an ephemeral per-boot key (which
// would break cross-restart chain verification). Only the explicit test
// constructor mints a throwaway key.
func TestWormExporterRefusesEmptyKey(t *testing.T) {
	store := objectstore.NewMemory()
	src := sourceOf(chainedEvents(1))

	if _, err := NewWormExporter(src, store, nil, nil, testLog()); err == nil {
		t.Error("NewWormExporter with empty PEMs must error (KEYS-004)")
	}
	if _, err := NewWormExporter(src, store, []byte("priv"), nil, testLog()); err == nil {
		t.Error("NewWormExporter with empty pubPEM must error (KEYS-004)")
	}
	// The production PG wiring must also refuse empty PEMs (it errors before
	// touching the pool, so a nil pool is fine here).
	if _, err := NewWormExporterPG(nil, store, nil, nil, testLog()); err == nil {
		t.Error("NewWormExporterPG with empty PEMs must error (KEYS-004)")
	}
	// The explicit test constructor still works.
	if _, err := NewWormExporterEphemeralForTest(src, store, testLog()); err != nil {
		t.Errorf("ephemeral test constructor failed: %v", err)
	}
}

// chainedEvents builds a synthetic, correctly-chained provider stream.
func chainedEvents(n int) []Event {
	out := make([]Event, n)
	prev := genesis
	for i := range out {
		out[i] = Event{
			Seq: int64(i + 1), Actor: "op", Action: "a",
			Data: map[string]any{"index": i}, PrevHash: prev,
		}
		hash, err := computeHash(
			providerStream,
			out[i].Seq,
			out[i].Actor,
			out[i].Action,
			out[i].Target,
			out[i].CreatedAt.UnixMicro(),
			out[i].Data,
			out[i].PrevHash,
		)
		if err != nil {
			panic(err)
		}
		out[i].Hash = hash
		prev = hash
	}
	return out
}

func sourceOf(events []Event) WormSource {
	return func(_ context.Context, afterSeq int64, limit int) ([]Event, error) {
		var page []Event
		for _, ev := range events {
			if ev.Seq > afterSeq && len(page) < limit {
				page = append(page, ev)
			}
		}
		return page, nil
	}
}

func testLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type failingPutStore struct {
	objectstore.Store
	failSuffix string
	failing    bool
}

func (s *failingPutStore) Put(ctx context.Context, key, contentType string, data []byte) error {
	if s.failing && strings.HasSuffix(key, s.failSuffix) {
		return errors.New("injected WORM object put failure")
	}
	return s.Store.Put(ctx, key, contentType, data)
}

type refusingKeyPutStore struct {
	objectstore.Store
	key      string
	attempts int
}

func (s *refusingKeyPutStore) Put(ctx context.Context, key, contentType string, data []byte) error {
	if key == s.key {
		s.attempts++
		return errors.New("injected refusal to rewrite existing WORM segment")
	}
	return s.Store.Put(ctx, key, contentType, data)
}

type countingGetStore struct {
	objectstore.Store
	gets map[string]int
}

func (s *countingGetStore) Get(ctx context.Context, key string) (objectstore.Object, error) {
	s.gets[key]++
	return s.Store.Get(ctx, key)
}

type countingLimitedStore struct {
	objectstore.Store
	listLimitedCalls int
	getLimitedCalls  map[string]int
}

func (s *countingLimitedStore) ListLimited(
	ctx context.Context,
	prefix string,
	maxKeys int,
) ([]string, error) {
	s.listLimitedCalls++
	return s.Store.ListLimited(ctx, prefix, maxKeys)
}

func (s *countingLimitedStore) GetLimited(
	ctx context.Context,
	key string,
	maxBytes int64,
) (objectstore.Object, error) {
	s.getLimitedCalls[key]++
	return s.Store.GetLimited(ctx, key, maxBytes)
}

type refusingLimitedListStore struct {
	objectstore.Store
	prefix string
	limit  int
}

func (s *refusingLimitedListStore) ListLimited(_ context.Context, prefix string, limit int) ([]string, error) {
	s.prefix, s.limit = prefix, limit
	return nil, objectstore.ErrTooMany
}

type duplicateArtifactListStore struct {
	objectstore.Store
	duplicate string
}

func (s *duplicateArtifactListStore) ListLimited(
	ctx context.Context,
	prefix string,
	limit int,
) ([]string, error) {
	keys, err := s.Store.ListLimited(ctx, prefix, limit)
	if err != nil {
		return nil, err
	}
	return append(keys, s.duplicate), nil
}

func TestWORMFailsClosedOnAggregateSegmentArtifactLimit(t *testing.T) {
	base := objectstore.NewMemory()
	objects := &refusingLimitedListStore{Store: base}
	w, err := NewWormExporterEphemeralForTest(sourceOf(nil), objects, testLog())
	if err != nil {
		t.Fatal(err)
	}

	if err := w.VerifyWORMChain(context.Background()); !errors.Is(err, objectstore.ErrTooMany) ||
		!strings.Contains(err.Error(), "aggregate") {
		t.Fatalf("aggregate segment artifact error = %v, want bounded fail-closed refusal", err)
	}
	if objects.prefix != wormPrefix+"segment-" || objects.limit != maxWORMSegmentArtifacts {
		t.Fatalf("limited list call = (%q, %d), want (%q, %d)",
			objects.prefix, objects.limit, wormPrefix+"segment-", maxWORMSegmentArtifacts)
	}
}

func TestWORMOrphanArtifactsRejectSignatureAndTail(t *testing.T) {
	const (
		firstSegment = wormPrefix + "segment-000000000001-000000000001.json"
		tailSegment  = wormPrefix + "segment-000000000002-000000000002.json"
	)
	ctx := context.Background()

	for _, tc := range []struct {
		name string
		want string
		make func(*testing.T) *WormExporter
	}{
		{
			name: "deleted tail JSON leaves orphan signature",
			want: "orphan signature",
			make: func(t *testing.T) *WormExporter {
				t.Helper()
				store := objectstore.NewMemory()
				events := chainedEvents(2)
				w, err := NewWormExporterEphemeralForTest(sourceOf(events[:1]), store, testLog())
				if err != nil {
					t.Fatal(err)
				}
				if n, err := w.ExportOnce(ctx); err != nil || n != 1 {
					t.Fatalf("first export = (%d, %v), want (1, nil)", n, err)
				}
				w.source = sourceOf(events)
				if n, err := w.ExportOnce(ctx); err != nil || n != 1 {
					t.Fatalf("tail export = (%d, %v), want (1, nil)", n, err)
				}
				tailSig, err := store.Get(ctx, tailSegment+".sig")
				if err != nil {
					t.Fatal(err)
				}
				if deleted, err := store.DeletePrefix(ctx, tailSegment); err != nil || deleted != 2 {
					t.Fatalf("delete tail JSON pair = (%d, %v), want (2, nil)", deleted, err)
				}
				if err := store.Put(
					ctx,
					tailSegment+".sig",
					"application/octet-stream",
					tailSig.Data,
				); err != nil {
					t.Fatal(err)
				}
				return w
			},
		},
		{
			name: "signature-only directory",
			want: "orphan signature",
			make: func(t *testing.T) *WormExporter {
				t.Helper()
				store := objectstore.NewMemory()
				w, err := NewWormExporterEphemeralForTest(sourceOf(nil), store, testLog())
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Put(
					ctx,
					firstSegment+".sig",
					"application/octet-stream",
					bytes.Repeat([]byte("s"), crypto.Ed25519SignatureSize),
				); err != nil {
					t.Fatal(err)
				}
				return w
			},
		},
		{
			name: "malformed signature artifact",
			want: "invalid audit WORM segment artifact",
			make: func(t *testing.T) *WormExporter {
				t.Helper()
				store := objectstore.NewMemory()
				w, err := NewWormExporterEphemeralForTest(sourceOf(nil), store, testLog())
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Put(
					ctx,
					wormPrefix+"segment-not-canonical.sig",
					"application/octet-stream",
					bytes.Repeat([]byte("s"), crypto.Ed25519SignatureSize),
				); err != nil {
					t.Fatal(err)
				}
				return w
			},
		},
		{
			name: "duplicate signature artifact",
			want: "duplicate signature",
			make: func(t *testing.T) *WormExporter {
				t.Helper()
				store := objectstore.NewMemory()
				w, err := NewWormExporterEphemeralForTest(sourceOf(chainedEvents(1)), store, testLog())
				if err != nil {
					t.Fatal(err)
				}
				if n, err := w.ExportOnce(ctx); err != nil || n != 1 {
					t.Fatalf("seed export = (%d, %v), want (1, nil)", n, err)
				}
				w.objects = &duplicateArtifactListStore{
					Store:     store,
					duplicate: firstSegment + ".sig",
				}
				return w
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.make(t)
			if err := w.VerifyWORMChain(ctx); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("strict verification error = %v, want error containing %q", err, tc.want)
			}
			if watermark, err := w.ExportedWatermark(ctx); err == nil ||
				!strings.Contains(err.Error(), tc.want) {
				t.Fatalf(
					"strict watermark = (%d, %v), want error containing %q",
					watermark,
					err,
					tc.want,
				)
			}
		})
	}
}

func TestWORMMissingSignatureAllowanceIsFinalExportRetryOnly(t *testing.T) {
	ctx := context.Background()
	store := objectstore.NewMemory()
	objects := &failingPutStore{Store: store, failSuffix: ".sig", failing: true}
	w, err := NewWormExporterEphemeralForTest(sourceOf(chainedEvents(3)), objects, testLog())
	if err != nil {
		t.Fatal(err)
	}

	if n, err := w.ExportOnce(ctx); err == nil || n != 0 {
		t.Fatalf("incomplete export = (%d, %v), want (0, injected signature error)", n, err)
	}
	if err := w.VerifyWORMChain(ctx); err == nil || !strings.Contains(err.Error(), "signature missing") {
		t.Fatalf("strict verification of incomplete tail = %v, want missing-signature rejection", err)
	}
	if watermark, err := w.ExportedWatermark(ctx); err == nil {
		t.Fatalf("strict watermark accepted incomplete tail at %d", watermark)
	}
	objects.failing = false
	if n, err := w.ExportOnce(ctx); err != nil || n != 3 {
		t.Fatalf("retry export = (%d, %v), want (3, nil)", n, err)
	}
	if err := w.VerifyWORMChain(ctx); err != nil {
		t.Fatalf("strict verification after retry: %v", err)
	}
}

func TestWORMRetryRejectsMissingSignatureBeforeFinalSegment(t *testing.T) {
	const middleSignature = wormPrefix + "segment-000000000002-000000000002.json.sig"
	ctx := context.Background()
	store := objectstore.NewMemory()
	events := chainedEvents(3)
	w, err := NewWormExporterEphemeralForTest(sourceOf(events[:1]), store, testLog())
	if err != nil {
		t.Fatal(err)
	}
	for want := 1; want <= len(events); want++ {
		w.source = sourceOf(events[:want])
		if n, err := w.ExportOnce(ctx); err != nil || n != 1 {
			t.Fatalf("export through seq %d = (%d, %v), want (1, nil)", want, n, err)
		}
	}
	if deleted, err := store.DeletePrefix(ctx, middleSignature); err != nil || deleted != 1 {
		t.Fatalf("delete middle signature = (%d, %v), want (1, nil)", deleted, err)
	}

	if _, _, _, err := w.lastExportedHead(ctx); err == nil || !strings.Contains(err.Error(), "signature missing") {
		t.Fatalf("retry cursor accepted non-final missing signature: %v", err)
	}
	if err := w.VerifyWORMChain(ctx); err == nil || !strings.Contains(err.Error(), "signature missing") {
		t.Fatalf("strict verification accepted non-final missing signature: %v", err)
	}
}

func TestWORMRetryRepairsExactSegmentAfterSourceGrowth(t *testing.T) {
	const partialKey = wormPrefix + "segment-000000000001-000000000003.json"
	ctx := context.Background()

	incomplete := func(t *testing.T, events []Event) (*WormExporter, *objectstore.MemStore, []byte) {
		t.Helper()
		store := objectstore.NewMemory()
		failing := &failingPutStore{Store: store, failSuffix: ".sig", failing: true}
		w, err := NewWormExporterEphemeralForTest(sourceOf(events), failing, testLog())
		if err != nil {
			t.Fatal(err)
		}
		if n, err := w.ExportOnce(ctx); err == nil || n != 0 {
			t.Fatalf("incomplete export = (%d, %v), want (0, injected signature error)", n, err)
		}
		obj, err := store.Get(ctx, partialKey)
		if err != nil {
			t.Fatal(err)
		}
		if watermark, err := w.ExportedWatermark(ctx); err == nil {
			t.Fatalf("strict watermark accepted incomplete tail at %d", watermark)
		}
		return w, store, obj.Data
	}

	t.Run("static source signs existing bytes without JSON rewrite", func(t *testing.T) {
		events := chainedEvents(3)
		w, store, original := incomplete(t, events)
		refusing := &refusingKeyPutStore{Store: store, key: partialKey}
		w.objects = refusing

		if n, err := w.ExportOnce(ctx); err != nil || n != len(events) {
			t.Fatalf("static retry = (%d, %v), want (%d, nil)", n, err, len(events))
		}
		if refusing.attempts != 0 {
			t.Fatalf("static retry attempted %d JSON rewrite(s), want 0", refusing.attempts)
		}
		repaired, err := store.Get(ctx, partialKey)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(repaired.Data, original) {
			t.Fatal("static retry changed the existing incomplete segment bytes")
		}
		if err := w.VerifyWORMChain(ctx); err != nil {
			t.Fatalf("strict verification after static retry: %v", err)
		}
	})

	t.Run("source growth repairs exact prefix then exports later rows", func(t *testing.T) {
		all := chainedEvents(5)
		w, store, original := incomplete(t, all[:3])
		refusing := &refusingKeyPutStore{Store: store, key: partialKey}
		w.objects = refusing
		w.source = sourceOf(all)

		if n, err := w.ExportOnce(ctx); err != nil || n != len(all) {
			t.Fatalf("growth retry = (%d, %v), want (%d, nil)", n, err, len(all))
		}
		if refusing.attempts != 0 {
			t.Fatalf("growth retry attempted %d partial-JSON rewrite(s), want 0", refusing.attempts)
		}
		repaired, err := store.Get(ctx, partialKey)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(repaired.Data, original) {
			t.Fatal("growth retry changed the existing incomplete segment bytes")
		}
		for _, key := range []string{
			partialKey,
			partialKey + ".sig",
			wormPrefix + "segment-000000000004-000000000005.json",
			wormPrefix + "segment-000000000004-000000000005.json.sig",
		} {
			if _, exists, err := store.Stat(ctx, key); err != nil || !exists {
				t.Fatalf("expected exact retry artifact %q = (exists %v, %v)", key, exists, err)
			}
		}
		if err := w.VerifyWORMChain(ctx); err != nil {
			t.Fatalf("strict verification after growth retry: %v", err)
		}
		if watermark, err := w.ExportedWatermark(ctx); err != nil || watermark != int64(len(all)) {
			t.Fatalf("strict watermark after growth retry = (%d, %v), want (%d, nil)",
				watermark, err, len(all))
		}
	})

	t.Run("tampered incomplete JSON is not signed", func(t *testing.T) {
		events := chainedEvents(3)
		w, store, raw := incomplete(t, events)
		var seg WormSegment
		if err := json.Unmarshal(raw, &seg); err != nil {
			t.Fatal(err)
		}
		seg.Events[1].Action = "provider.tampered"
		tampered, err := json.Marshal(seg)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Put(ctx, partialKey, "application/json", tampered); err != nil {
			t.Fatal(err)
		}
		w.objects = store

		if n, err := w.ExportOnce(ctx); err == nil || n != 0 ||
			!strings.Contains(err.Error(), "diverges") {
			t.Fatalf("tampered partial retry = (%d, %v), want divergent-tail rejection", n, err)
		}
		if _, exists, err := store.Stat(ctx, partialKey+".sig"); err != nil || exists {
			t.Fatalf("tampered partial signature = (exists %v, %v), want absent", exists, err)
		}
	})

	t.Run("live source divergence is not signed", func(t *testing.T) {
		events := chainedEvents(3)
		w, store, _ := incomplete(t, events)
		diverged := chainedEvents(3)
		diverged[0].Action = "provider.diverged"
		prevHash := genesis
		for i := range diverged {
			diverged[i].PrevHash = prevHash
			hash, err := computeHash(
				providerStream,
				diverged[i].Seq,
				diverged[i].Actor,
				diverged[i].Action,
				diverged[i].Target,
				diverged[i].CreatedAt.UnixMicro(),
				diverged[i].Data,
				diverged[i].PrevHash,
			)
			if err != nil {
				t.Fatal(err)
			}
			diverged[i].Hash = hash
			prevHash = hash
		}
		w.objects = store
		w.source = sourceOf(diverged)

		if n, err := w.ExportOnce(ctx); err == nil || n != 0 ||
			!strings.Contains(err.Error(), "diverges") {
			t.Fatalf("divergent source retry = (%d, %v), want divergent-tail rejection", n, err)
		}
		if _, exists, err := store.Stat(ctx, partialKey+".sig"); err != nil || exists {
			t.Fatalf("divergent source signature = (exists %v, %v), want absent", exists, err)
		}
	})
}

func TestWORMObjectSizeBounds(t *testing.T) {
	const segmentKey = wormPrefix + "segment-000000000001-000000000001.json"
	for _, tc := range []struct {
		name        string
		key         string
		contentType string
		limit       int64
	}{
		{name: "public-key", key: wormPrefix + "signing.pub", contentType: "application/x-pem-file", limit: maxWORMPublicKeyBytes},
		{name: "segment", key: segmentKey, contentType: "application/json", limit: maxWORMSegmentBytes},
		{name: "signature", key: segmentKey + ".sig", contentType: "application/octet-stream", limit: maxWORMSignatureBytes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			base := objectstore.NewMemory()
			exporter, err := NewWormExporterEphemeralForTest(sourceOf(chainedEvents(1)), base, testLog())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := exporter.ExportOnce(ctx); err != nil {
				t.Fatal(err)
			}
			if err := base.Put(ctx, tc.key, tc.contentType, bytes.Repeat([]byte("x"), int(tc.limit)+1)); err != nil {
				t.Fatal(err)
			}
			counted := &countingGetStore{Store: base, gets: map[string]int{}}
			exporter.objects = counted

			err = exporter.VerifyWORMChain(ctx)
			if !errors.Is(err, objectstore.ErrTooLarge) {
				t.Fatalf("one-past %s error = %v, want ErrTooLarge", tc.name, err)
			}
			if counted.gets[tc.key] != 0 {
				t.Fatalf("oversized WORM %s used whole-object Get %d time(s), want bounded refusal before buffering", tc.name, counted.gets[tc.key])
			}
		})
	}
}

func TestWORMObjectExactSizeBounds(t *testing.T) {
	ctx := context.Background()
	priv, pub, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(pub)) >= maxWORMPublicKeyBytes {
		t.Fatalf("generated public key unexpectedly exceeds test ceiling: %d", len(pub))
	}
	pub = append(pub, bytes.Repeat([]byte("\n"), int(maxWORMPublicKeyBytes)-len(pub))...)

	store := objectstore.NewMemory()
	exporter, err := NewWormExporter(sourceOf(chainedEvents(1)), store, priv, pub, testLog())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exporter.ExportOnce(ctx); err != nil {
		t.Fatal(err)
	}
	const segmentKey = wormPrefix + "segment-000000000001-000000000001.json"
	obj, err := store.Get(ctx, segmentKey)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(obj.Data)) >= maxWORMSegmentBytes {
		t.Fatalf("generated segment unexpectedly exceeds test ceiling: %d", len(obj.Data))
	}
	exactSegment := append(append([]byte(nil), obj.Data...),
		bytes.Repeat([]byte(" "), int(maxWORMSegmentBytes)-len(obj.Data))...)
	sig, err := crypto.SignEd25519(priv, exactSegment)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(sig)) != maxWORMSignatureBytes {
		t.Fatalf("signature size = %d, want exact ceiling %d", len(sig), maxWORMSignatureBytes)
	}
	if err := store.Put(ctx, segmentKey, "application/json", exactSegment); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(ctx, segmentKey+".sig", "application/octet-stream", sig); err != nil {
		t.Fatal(err)
	}
	if err := exporter.VerifyWORMChain(ctx); err != nil {
		t.Fatalf("exact-limit public key, segment, and signature must verify: %v", err)
	}
}

func TestWORMEventCardinalityBounds(t *testing.T) {
	t.Run("exact", func(t *testing.T) {
		store := objectstore.NewMemory()
		exporter, err := NewWormExporterEphemeralForTest(sourceOf(chainedEvents(MaxExportPageSize)), store, testLog())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := exporter.ExportOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := exporter.VerifyWORMChain(context.Background()); err != nil {
			t.Fatalf("exact event limit must verify: %v", err)
		}
	})

	t.Run("export-one-past", func(t *testing.T) {
		ctx := context.Background()
		store := objectstore.NewMemory()
		exporter, err := NewWormExporterEphemeralForTest(
			func(context.Context, int64, int) ([]Event, error) {
				return chainedEvents(MaxExportPageSize + 1), nil
			},
			store,
			testLog(),
		)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := exporter.ExportOnce(ctx); err == nil || !strings.Contains(err.Error(), "event limit") {
			t.Fatalf("one-past source cardinality error = %v, want explicit limit rejection", err)
		}
		if keys, err := store.List(ctx, wormPrefix+"segment-"); err != nil {
			t.Fatal(err)
		} else if len(keys) != 0 {
			t.Fatalf("one-past source wrote WORM segment objects: %v", keys)
		}
	})

	t.Run("one-past", func(t *testing.T) {
		ctx := context.Background()
		store := objectstore.NewMemory()
		exporter, err := NewWormExporterEphemeralForTest(sourceOf(nil), store, testLog())
		if err != nil {
			t.Fatal(err)
		}
		if err := exporter.ensurePublicKey(ctx); err != nil {
			t.Fatal(err)
		}
		events := chainedEvents(MaxExportPageSize + 1)
		seg := WormSegment{
			FormatVersion: 1,
			Stream:        "provider",
			FromSeq:       1,
			ToSeq:         int64(len(events)),
			ExportedAt:    time.Now().UTC(),
			Events:        events,
		}
		raw, err := json.Marshal(seg)
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(raw)) > maxWORMSegmentBytes {
			t.Fatalf("cardinality fixture exceeds byte ceiling: %d", len(raw))
		}
		sig, err := crypto.SignEd25519(exporter.privPEM, raw)
		if err != nil {
			t.Fatal(err)
		}
		key := wormPrefix + "segment-000000000001-000000001001.json"
		if err := store.Put(ctx, key, "application/json", raw); err != nil {
			t.Fatal(err)
		}
		if err := store.Put(ctx, key+".sig", "application/octet-stream", sig); err != nil {
			t.Fatal(err)
		}
		if err := exporter.VerifyWORMChain(ctx); err == nil || !strings.Contains(err.Error(), "event limit") {
			t.Fatalf("one-past event cardinality error = %v, want explicit limit rejection", err)
		}
	})
}

type providerEventRow struct {
	data []byte
}

func (r providerEventRow) Scan(dest ...any) error {
	*dest[0].(*int64) = 1
	*dest[1].(*string) = "operator"
	*dest[2].(*string) = "provider.test"
	*dest[3].(*string) = "target"
	*dest[4].(*[]byte) = r.data
	*dest[5].(*string) = genesis
	*dest[6].(*string) = "hash"
	*dest[7].(*time.Time) = time.Unix(1700000000, 0).UTC()
	return nil
}

func TestScanProviderEventRejectsCorruptDataJSON(t *testing.T) {
	if _, err := scanProviderEvent(providerEventRow{data: []byte(`{"actor":`)}); err == nil {
		t.Fatal("corrupt provider audit event data must return an error, not an empty event data map")
	}
}

// U-041: export → verify round-trips; incremental exports build separate
// signed segments and the cross-segment chain verifies end to end.
func TestWormExportAndChainVerify(t *testing.T) {
	all := chainedEvents(7)
	store := objectstore.NewMemory()
	ctx := context.Background()

	// First export sees only the first 4 events.
	w, err := NewWormExporterEphemeralForTest(sourceOf(all[:4]), store, testLog())
	if err != nil {
		t.Fatal(err)
	}
	if n, err := w.ExportOnce(ctx); err != nil || n != 4 {
		t.Fatalf("first export: n=%d err=%v", n, err)
	}
	// Second export picks up the rest from the derived cursor.
	w.source = sourceOf(all)
	if n, err := w.ExportOnce(ctx); err != nil || n != 3 {
		t.Fatalf("second export: n=%d err=%v", n, err)
	}
	// Idempotent when nothing is new.
	if n, err := w.ExportOnce(ctx); err != nil || n != 0 {
		t.Fatalf("noop export: n=%d err=%v", n, err)
	}
	if err := w.VerifyWORMChain(ctx); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// The public key is published next to the segments.
	if _, err := store.Get(ctx, "worm/audit/provider/signing.pub"); err != nil {
		t.Fatal("verification key not published")
	}
	keys, _ := store.List(ctx, "worm/audit/provider/segment-")
	if len(keys) != 4 { // 2 segments + 2 signatures
		t.Fatalf("objects = %v", keys)
	}
}

func TestWormCatchUpDrainsMultiplePages(t *testing.T) {
	ctx := context.Background()
	events := chainedEvents(2*MaxExportPageSize + 17)
	store := objectstore.NewMemory()
	w, err := NewWormExporterEphemeralForTest(sourceOf(events), store, testLog())
	if err != nil {
		t.Fatal(err)
	}

	exported, lagging, err := w.exportCatchUp(ctx)
	if err != nil || lagging || exported != len(events) {
		t.Fatalf("multi-page catch-up = (%d, %v, %v), want (%d, false, nil)",
			exported, lagging, err, len(events))
	}
	if err := w.VerifyWORMChain(ctx); err != nil {
		t.Fatalf("multi-page chain verification: %v", err)
	}
	if watermark, err := w.ExportedWatermark(ctx); err != nil || watermark != int64(len(events)) {
		t.Fatalf("multi-page watermark = (%d, %v), want (%d, nil)", watermark, err, len(events))
	}
}

func TestWORMCatchUpHistoryScanBound(t *testing.T) {
	const (
		seedSegmentKey = wormPrefix + "segment-000000000001-000000000001.json"
		publicKey      = wormPrefix + "signing.pub"
	)
	for _, tc := range []struct {
		name    string
		pages   int
		pending int
	}{
		{name: "one_page", pages: 1},
		{name: "four_pages", pages: 4},
		{
			name:    "max_pages_plus_pending_lag_probe",
			pages:   maxWORMExportPagesPerCycle,
			pending: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			base := objectstore.NewMemory()
			all := chainedEvents(1 + tc.pages*MaxExportPageSize + tc.pending)
			w, err := NewWormExporterEphemeralForTest(sourceOf(all[:1]), base, testLog())
			if err != nil {
				t.Fatal(err)
			}
			if n, err := w.ExportOnce(ctx); err != nil || n != 1 {
				t.Fatalf("seed export = (%d, %v), want (1, nil)", n, err)
			}

			counted := &countingLimitedStore{
				Store:           base,
				getLimitedCalls: map[string]int{},
			}
			w.objects = counted
			w.source = sourceOf(all)
			w.runCycle(ctx)

			if counted.listLimitedCalls != 2 {
				t.Fatalf(
					"full-history scans for %d catch-up pages = %d, want exactly initial+final (2)",
					tc.pages,
					counted.listLimitedCalls,
				)
			}
			for _, key := range []string{seedSegmentKey, seedSegmentKey + ".sig"} {
				if got := counted.getLimitedCalls[key]; got != 2 {
					t.Fatalf(
						"pre-existing history object %q reads for %d pages = %d, want initial+final (2)",
						key,
						tc.pages,
						got,
					)
				}
			}
			if got := counted.getLimitedCalls[publicKey]; got != 3 {
				t.Fatalf(
					"public-key reads for %d pages = %d, want initial scan+one catch-up check+final scan (3)",
					tc.pages,
					got,
				)
			}
			if tc.pending == 0 {
				if got := w.lastSuccessUnix.Load(); got == 0 {
					t.Fatal("bounded catch-up and final verification did not record success")
				}
				if got := w.lagging.Load(); got != 0 {
					t.Fatalf("fully drained catch-up lag state = %d, want 0", got)
				}
			} else {
				if got := w.lastSuccessUnix.Load(); got != 0 {
					t.Fatalf("lagged catch-up recorded false success at %d", got)
				}
				if got := w.lagging.Load(); got != 1 {
					t.Fatalf("pending-event lag state = %d, want 1", got)
				}
			}
		})
	}
}

func TestWORMCatchUpCursorRejectsDiscontinuousSource(t *testing.T) {
	valid := chainedEvents(MaxExportPageSize + 1)
	for _, tc := range []struct {
		name   string
		mutate func(*Event)
		want   string
	}{
		{
			name: "sequence_gap",
			mutate: func(ev *Event) {
				ev.Seq++
			},
			want: "sequence",
		},
		{
			name: "broken_page_link",
			mutate: func(ev *Event) {
				ev.PrevHash = genesis
				ev.Hash, _ = computeHash(
					providerStream,
					ev.Seq,
					ev.Actor,
					ev.Action,
					ev.Target,
					ev.CreatedAt.UnixMicro(),
					ev.Data,
					ev.PrevHash,
				)
			},
			want: "previous hash",
		},
		{
			name: "canonical_hash_mismatch",
			mutate: func(ev *Event) {
				ev.Action = "provider.tampered"
			},
			want: "canonical hash",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			baseSource := sourceOf(valid)
			source := func(ctx context.Context, afterSeq int64, limit int) ([]Event, error) {
				page, err := baseSource(ctx, afterSeq, limit)
				if err != nil || afterSeq != MaxExportPageSize || len(page) == 0 {
					return page, err
				}
				tc.mutate(&page[0])
				return page, nil
			}
			store := objectstore.NewMemory()
			w, err := NewWormExporterEphemeralForTest(source, store, testLog())
			if err != nil {
				t.Fatal(err)
			}

			exported, lagging, err := w.exportCatchUp(ctx)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("discontinuous catch-up error = %v, want error containing %q", err, tc.want)
			}
			if exported != MaxExportPageSize || lagging {
				t.Fatalf(
					"discontinuous catch-up state = (%d, %v), want (%d, false)",
					exported,
					lagging,
					MaxExportPageSize,
				)
			}
			keys, listErr := store.List(ctx, wormPrefix+"segment-")
			if listErr != nil {
				t.Fatal(listErr)
			}
			if len(keys) != 2 {
				t.Fatalf("discontinuous source wrote objects past first verified page: %v", keys)
			}
			if watermark, watermarkErr := w.ExportedWatermark(ctx); watermarkErr != nil ||
				watermark != MaxExportPageSize {
				t.Fatalf(
					"verified watermark after rejection = (%d, %v), want (%d, nil)",
					watermark,
					watermarkErr,
					MaxExportPageSize,
				)
			}
		})
	}
}

func TestWormRunCycleSignalsBoundedLagWithoutFalseSuccess(t *testing.T) {
	ctx := context.Background()
	events := chainedEvents(maxWORMExportPagesPerCycle*MaxExportPageSize + 1)
	reg := metrics.New("test", "lag")
	w, err := NewWormExporterEphemeralForTest(sourceOf(events), objectstore.NewMemory(), testLog())
	if err != nil {
		t.Fatal(err)
	}
	w.WithMetrics(reg)

	w.runCycle(ctx)
	wantFirst := maxWORMExportPagesPerCycle * MaxExportPageSize
	if got := w.lastSuccessUnix.Load(); got != 0 {
		t.Fatalf("lagged cycle advanced last success to %d", got)
	}
	if got := w.lagging.Load(); got != 1 {
		t.Fatalf("lag gauge state = %d, want 1 immediately", got)
	}
	if got := reg.Counter("probectl_audit_worm_lagged_cycles_total", "").Value(); got != 1 {
		t.Fatalf("lagged cycles = %d, want 1", got)
	}
	if got := reg.Counter("probectl_audit_worm_exported_events_total", "").Value(); got != uint64(wantFirst) {
		t.Fatalf("verified exported events after bounded cycle = %d, want %d", got, wantFirst)
	}
	if watermark, err := w.ExportedWatermark(ctx); err != nil || watermark != int64(wantFirst) {
		t.Fatalf("lagged-cycle watermark = (%d, %v), want (%d, nil)", watermark, err, wantFirst)
	}

	// The next bounded cycle drains the one-event tail. Only this fully caught-up
	// and verified cycle may clear lag and advance last_success.
	w.runCycle(ctx)
	if got := w.lagging.Load(); got != 0 {
		t.Fatalf("drained lag gauge state = %d, want 0", got)
	}
	if got := w.lastSuccessUnix.Load(); got == 0 {
		t.Fatal("drained and verified cycle did not advance last success")
	}
	if got := reg.Counter("probectl_audit_worm_exported_events_total", "").Value(); got != uint64(len(events)) {
		t.Fatalf("verified exported events after drain = %d, want %d", got, len(events))
	}
}

func TestWormExportRejectsInvalidRawSourceBeforeWriting(t *testing.T) {
	valid := chainedEvents(2)
	for _, tc := range []struct {
		name   string
		events func() []Event
		want   string
	}{
		{
			name: "sequence gap",
			events: func() []Event {
				return append([]Event(nil), valid[1:]...)
			},
			want: "sequence",
		},
		{
			name: "broken link",
			events: func() []Event {
				out := append([]Event(nil), valid[:1]...)
				out[0].PrevHash = "forged-anchor"
				out[0].Hash, _ = computeHash(
					providerStream,
					out[0].Seq,
					out[0].Actor,
					out[0].Action,
					out[0].Target,
					out[0].CreatedAt.UnixMicro(),
					out[0].Data,
					out[0].PrevHash,
				)
				return out
			},
			want: "previous hash",
		},
		{
			name: "canonical hash mismatch",
			events: func() []Event {
				out := append([]Event(nil), valid[:1]...)
				out[0].Action = "provider.tampered"
				return out
			},
			want: "canonical hash",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			store := objectstore.NewMemory()
			w, err := NewWormExporterEphemeralForTest(sourceOf(tc.events()), store, testLog())
			if err != nil {
				t.Fatal(err)
			}

			if n, err := w.ExportOnce(ctx); err == nil || n != 0 || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("invalid source export = (%d, %v), want (0, error containing %q)", n, err, tc.want)
			}
			if store.Len() != 0 {
				keys, _ := store.List(ctx, wormPrefix)
				t.Fatalf("invalid source wrote WORM objects before validation: %v", keys)
			}
		})
	}
}

func TestWormExportRejectsRawSourceDivergingFromSignedAnchor(t *testing.T) {
	ctx := context.Background()
	all := chainedEvents(3)
	store := objectstore.NewMemory()
	w, err := NewWormExporterEphemeralForTest(sourceOf(all[:2]), store, testLog())
	if err != nil {
		t.Fatal(err)
	}
	if n, err := w.ExportOnce(ctx); err != nil || n != 2 {
		t.Fatalf("seed export = (%d, %v), want (2, nil)", n, err)
	}
	before := store.Len()

	diverged := append([]Event(nil), all...)
	diverged[2].PrevHash = genesis
	diverged[2].Hash, _ = computeHash(
		providerStream,
		diverged[2].Seq,
		diverged[2].Actor,
		diverged[2].Action,
		diverged[2].Target,
		diverged[2].CreatedAt.UnixMicro(),
		diverged[2].Data,
		diverged[2].PrevHash,
	)
	w.source = sourceOf(diverged)
	if n, err := w.ExportOnce(ctx); err == nil || n != 0 || !strings.Contains(err.Error(), "previous hash") {
		t.Fatalf("divergent source export = (%d, %v), want signed-anchor rejection", n, err)
	}
	if got := store.Len(); got != before {
		t.Fatalf("divergent source changed object count from %d to %d", before, got)
	}
	if watermark, err := w.ExportedWatermark(ctx); err != nil || watermark != 2 {
		t.Fatalf("watermark after divergent source = (%d, %v), want (2, nil)", watermark, err)
	}
}

func TestWormExportedWatermarkRejectsPartialSegment(t *testing.T) {
	for _, tc := range []struct {
		name       string
		failSuffix string
	}{
		{name: "missing_signature", failSuffix: ".sig"},
		{name: "missing_public_key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			base := objectstore.NewMemory()
			objects := &failingPutStore{Store: base, failSuffix: tc.failSuffix, failing: true}
			w, err := NewWormExporterEphemeralForTest(sourceOf(chainedEvents(3)), objects, testLog())
			if err != nil {
				t.Fatal(err)
			}

			if tc.failSuffix == "" {
				objects.failing = false
				if n, err := w.ExportOnce(ctx); err != nil || n != 3 {
					t.Fatalf("seed signed segment = (%d, %v), want (3, nil)", n, err)
				}
				if deleted, err := base.DeletePrefix(ctx, wormPrefix+"signing.pub"); err != nil || deleted != 1 {
					t.Fatalf("remove public-key companion = (%d, %v), want (1, nil)", deleted, err)
				}
			} else if n, err := w.ExportOnce(ctx); err == nil || n != 0 {
				t.Fatalf("partial export = (%d, %v), want (0, injected error)", n, err)
			}
			keys, err := base.List(ctx, wormPrefix+"segment-")
			if err != nil {
				t.Fatal(err)
			}
			hasUnsignedCandidate := false
			for _, key := range keys {
				if strings.HasSuffix(key, ".json") {
					hasUnsignedCandidate = true
				}
			}
			if !hasUnsignedCandidate {
				t.Fatalf("failure did not leave the partial segment needed by this regression: %v", keys)
			}

			if watermark, err := w.ExportedWatermark(ctx); err == nil {
				t.Fatalf("partial WORM watermark = %d, want fail-closed error", watermark)
			}

			runner := NewRetentionRunnerPG(
				nil,
				RetentionPolicy{Window: time.Hour},
				w.ExportedWatermark,
				testLog(),
			)
			summary, err := runner.Tick(ctx)
			if err == nil {
				t.Fatal("retention accepted a partial WORM watermark")
			}
			if summary.ProviderPruned != 0 {
				t.Fatalf("provider rows pruned from partial WORM watermark = %d, want 0", summary.ProviderPruned)
			}
		})
	}
}

func TestWormExportRetriesMissingSignatureAndPublicKey(t *testing.T) {
	for _, tc := range []struct {
		name       string
		failSuffix string
	}{
		{name: "signature", failSuffix: ".sig"},
		{name: "public_key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			base := objectstore.NewMemory()
			objects := &failingPutStore{Store: base, failSuffix: tc.failSuffix, failing: true}
			w, err := NewWormExporterEphemeralForTest(sourceOf(chainedEvents(3)), objects, testLog())
			if err != nil {
				t.Fatal(err)
			}

			wantRetry := 3
			if tc.failSuffix == "" {
				objects.failing = false
				if n, err := w.ExportOnce(ctx); err != nil || n != 3 {
					t.Fatalf("seed signed segment = (%d, %v), want (3, nil)", n, err)
				}
				if deleted, err := base.DeletePrefix(ctx, wormPrefix+"signing.pub"); err != nil || deleted != 1 {
					t.Fatalf("remove public-key companion = (%d, %v), want (1, nil)", deleted, err)
				}
				wantRetry = 0
			} else if n, err := w.ExportOnce(ctx); err == nil || n != 0 {
				t.Fatalf("partial export = (%d, %v), want (0, injected error)", n, err)
			}
			objects.failing = false
			if n, err := w.ExportOnce(ctx); err != nil || n != wantRetry {
				t.Fatalf("retry export = (%d, %v), want (%d, nil)", n, err, wantRetry)
			}
			if watermark, err := w.ExportedWatermark(ctx); err != nil || watermark != 3 {
				t.Fatalf("watermark after retry = (%d, %v), want (3, nil)", watermark, err)
			}
			if err := w.VerifyWORMChain(ctx); err != nil {
				t.Fatalf("chain after retry: %v", err)
			}
		})
	}
}

func TestWormExporterMetricsRecordSuccessAndFailures(t *testing.T) {
	reg := metrics.New("test", "abc")
	w, err := NewWormExporterEphemeralForTest(sourceOf(chainedEvents(1)), objectstore.NewMemory(), testLog())
	if err != nil {
		t.Fatal(err)
	}
	w.WithMetrics(reg)

	if got := w.lastSuccessUnix.Load(); got != 0 {
		t.Fatalf("last success starts at %d, want 0 before the first good cycle", got)
	}
	before := time.Now().Unix()
	w.recordSuccess()
	if got := w.lastSuccessUnix.Load(); got < before {
		t.Fatalf("last success = %d, want >= %d", got, before)
	}

	w.recordExportFailure()
	if got := reg.Counter("probectl_audit_worm_export_failures_total", "").Value(); got != 1 {
		t.Fatalf("export failures = %d, want 1", got)
	}
	w.recordVerifyFailure(errors.New("segment worm/audit/provider/segment-0001 signature INVALID (tampered?)"))
	if got := reg.Counter("probectl_audit_worm_chain_failures_total", "").Value(); got != 1 {
		t.Fatalf("chain failures = %d, want 1", got)
	}
	if got := reg.Counter("probectl_audit_worm_signature_failures_total", "").Value(); got != 1 {
		t.Fatalf("signature failures = %d, want 1", got)
	}
}

// Tampering with an exported segment breaks its signature — detected.
func TestWormTamperedSegmentFailsVerification(t *testing.T) {
	store := objectstore.NewMemory()
	ctx := context.Background()
	w, _ := NewWormExporterEphemeralForTest(sourceOf(chainedEvents(3)), store, testLog())
	if _, err := w.ExportOnce(ctx); err != nil {
		t.Fatal(err)
	}
	keys, _ := store.List(ctx, "worm/audit/provider/segment-")
	var segKey string
	for _, k := range keys {
		if !strings.HasSuffix(k, ".sig") {
			segKey = k
		}
	}
	obj, _ := store.Get(ctx, segKey)
	tampered := []byte(strings.Replace(string(obj.Data), `"action":"a"`, `"action":"evil"`, 1))
	_ = store.Put(ctx, segKey, "application/json", tampered)

	err := w.VerifyWORMChain(ctx)
	if err == nil || !strings.Contains(err.Error(), "signature INVALID") {
		t.Fatalf("tampered segment passed: %v", err)
	}
	if watermark, err := w.ExportedWatermark(ctx); err == nil {
		t.Fatalf("tampered segment advanced watermark to %d", watermark)
	}
}

func TestWormExportMinimizesRawPersonalFields(t *testing.T) {
	store := objectstore.NewMemory()
	ctx := context.Background()
	events := []Event{{
		Seq:      1,
		Actor:    "operator@example.com",
		Action:   "breakglass.grant",
		Target:   "tenant:alice@example.com",
		Data:     map[string]any{"email": "alice@example.com", "reason": "support"},
		PrevHash: genesis,
	}}
	events[0].Hash, _ = computeHash(
		providerStream,
		events[0].Seq,
		events[0].Actor,
		events[0].Action,
		events[0].Target,
		events[0].CreatedAt.UnixMicro(),
		events[0].Data,
		events[0].PrevHash,
	)
	w, _ := NewWormExporterEphemeralForTest(sourceOf(events), store, testLog())
	if _, err := w.ExportOnce(ctx); err != nil {
		t.Fatal(err)
	}
	keys, _ := store.List(ctx, "worm/audit/provider/segment-")
	var segKey string
	for _, k := range keys {
		if !strings.HasSuffix(k, ".sig") {
			segKey = k
		}
	}
	obj, _ := store.Get(ctx, segKey)
	lower := strings.ToLower(string(obj.Data))
	for _, leaked := range []string{"operator@example.com", "alice@example.com", "support"} {
		if strings.Contains(lower, leaked) {
			t.Fatalf("WORM segment leaked %q: %s", leaked, obj.Data)
		}
	}
	if err := w.VerifyWORMChain(ctx); err != nil {
		t.Fatalf("minimized WORM segment must still verify: %v", err)
	}
}

// KEYS-002 (D2): the resolved signing key is STABLE across restarts (a key
// FILE is generated once then reused), an env base64 key passes through, and
// the resolver FAILS CLOSED when WORM export is enabled with no key — the
// control plane must never silently mint an ephemeral per-boot key.
func TestResolveWormSigningKeyStableAndFailClosed(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "worm-signing.pem")

	// First boot generates + persists; second boot REUSES the same key.
	priv1, pub1, gen1, err := ResolveWormSigningKey("", keyFile, false)
	if err != nil || !gen1 {
		t.Fatalf("first resolve: gen=%v err=%v", gen1, err)
	}
	priv2, pub2, gen2, err := ResolveWormSigningKey("", keyFile, false)
	if err != nil || gen2 {
		t.Fatalf("second resolve: gen=%v err=%v", gen2, err)
	}
	if !bytes.Equal(priv1, priv2) || !bytes.Equal(pub1, pub2) {
		t.Fatal("a persisted key file must yield the SAME keypair across restarts")
	}

	// An env base64 PEM private key passes through and derives its public half.
	pemPriv, _, gerr := crypto.GenerateEd25519KeyPEM()
	if gerr != nil {
		t.Fatal(gerr)
	}
	ep, epub, egen, eerr := ResolveWormSigningKey(base64.StdEncoding.EncodeToString(pemPriv), "", false)
	if eerr != nil || egen || len(epub) == 0 {
		t.Fatalf("env key resolve: gen=%v err=%v", egen, eerr)
	}
	if !bytes.Equal(ep, pemPriv) {
		t.Fatal("env-supplied private PEM must pass through unchanged")
	}

	// No key configured but WORM export enabled → FAIL CLOSED (both profiles).
	if _, _, _, e := ResolveWormSigningKey("", "", false); e == nil || !strings.Contains(e.Error(), "ephemeral") {
		t.Fatalf("no key must fail closed (non-regulated): %v", e)
	}
	if _, _, _, e := ResolveWormSigningKey("", "", true); e == nil || !strings.Contains(e.Error(), "at-rest encryption is required") {
		t.Fatalf("no key in regulated profile must fail closed with context: %v", e)
	}
}

// The exported chain VERIFIES after a restart that reuses the persisted key,
// and FAILS under a fresh (ephemeral) key — the exact regression KEYS-002
// closes (a per-boot key broke cross-restart verification).
func TestWormChainVerifiesAcrossRestartWithPersistedKey(t *testing.T) {
	ctx := context.Background()
	store := objectstore.NewMemory()
	keyFile := filepath.Join(t.TempDir(), "worm-signing.pem")

	// Boot 1: resolve (generate) the key, export segments.
	priv1, pub1, _, err := ResolveWormSigningKey("", keyFile, false)
	if err != nil {
		t.Fatal(err)
	}
	w1, err := NewWormExporter(sourceOf(chainedEvents(5)), store, priv1, pub1, testLog())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w1.ExportOnce(ctx); err != nil {
		t.Fatal(err)
	}

	// Boot 2: the SAME persisted key → the exported chain verifies.
	priv2, pub2, _, err := ResolveWormSigningKey("", keyFile, false)
	if err != nil {
		t.Fatal(err)
	}
	w2, _ := NewWormExporter(sourceOf(nil), store, priv2, pub2, testLog())
	if err := w2.VerifyWORMChain(ctx); err != nil {
		t.Fatalf("chain must verify across a restart with the persisted key: %v", err)
	}

	// A fresh ephemeral key (the OLD per-boot behavior) CANNOT verify it.
	ephPriv, ephPub, _ := crypto.GenerateEd25519KeyPEM()
	w3, _ := NewWormExporter(sourceOf(nil), store, ephPriv, ephPub, testLog())
	if err := w3.VerifyWORMChain(ctx); err == nil {
		t.Fatal("an ephemeral key must NOT verify the chain signed by the persisted key")
	}
}

// A purge in the source (events vanish before export) surfaces as a seq gap.
func TestWormDetectsPurgeGap(t *testing.T) {
	store := objectstore.NewMemory()
	ctx := context.Background()
	all := chainedEvents(6)
	purged := append(append([]Event{}, all[:2]...), all[4:]...) // 3 and 4 are gone

	w, _ := NewWormExporterEphemeralForTest(sourceOf(purged), store, testLog())
	if n, err := w.ExportOnce(ctx); err == nil || n != 0 || !strings.Contains(err.Error(), "sequence") {
		t.Fatalf("purged source export = (%d, %v), want pre-write sequence rejection", n, err)
	}
	if store.Len() != 0 {
		t.Fatalf("purged source wrote %d WORM objects, want 0", store.Len())
	}
}

// The retention worker reads the export and may not write to it. On a new installation it starts before anything
// was exported, and the control plane waits for it: without the key in place, neither would ever start.
func TestWormPublicKeyIsThereForAReaderThatMayNotWrite(t *testing.T) {
	ctx := context.Background()
	store, err := objectstore.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	priv, pub, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	reader := func() error {
		w, err := NewWormExporter(func(context.Context, int64, int) ([]Event, error) { return nil, nil },
			&failingPutStore{Store: store, failing: true}, priv, pub, testLog())
		if err != nil {
			t.Fatal(err)
		}
		return w.publishPublicKey(ctx)
	}
	if reader() == nil {
		t.Fatal("the reader starts without the key, so this test proves nothing")
	}
	for range 2 { // every start does it again
		if err := PublishWormPublicKey(ctx, store, priv, pub); err != nil {
			t.Fatal(err)
		}
		if err := reader(); err != nil {
			t.Fatalf("a reader that may not write cannot start on a new installation: %v", err)
		}
	}
	otherPriv, otherPub, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if err := PublishWormPublicKey(ctx, store, otherPriv, otherPub); err == nil {
		t.Fatal("another key replaced the one that signed the export")
	}
}
