// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

const (
	spoolTenantA = "00000000-0000-4000-8000-0000000000a1"
	spoolTenantB = "00000000-0000-4000-8000-0000000000b2"
)

func withSpoolKey(t *testing.T) {
	t.Helper()
	tenantcrypto.Reset()
	t.Cleanup(tenantcrypto.Reset)
	sealer, err := tenantcrypto.NewEnvelopeSealer("spool-test",
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	tenantcrypto.SetPrimary(sealer)
}

type replayedAudit struct {
	tenant, actor, action, target string
	data                          map[string]any
}

// spoolServer is a control plane whose audit writes are refused (a fenced
// writer) and whose replays are recorded, spooling into dir.
func spoolServer(t *testing.T, dir string) (*Server, func(tenant string) (int, error), *[]replayedAudit) {
	t.Helper()
	srv := testServer(nil)
	srv.routeAudit = func(*http.Request, string, string, map[string]any) error { return readOnlyRefusal() }
	var replayed []replayedAudit
	srv.routeAuditReplay = func(_ context.Context, tenant, actor, action, target string, data map[string]any) error {
		replayed = append(replayed, replayedAudit{tenant, actor, action, target, data})
		return nil
	}
	if err := srv.WithAuditSpool(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	read := srv.auditRoute(apiRoute{Method: http.MethodGet, Pattern: "/v1/tests"}, auditWrapped(auditFacetSensitiveRead),
		func(w http.ResponseWriter, _ *http.Request) error {
			w.WriteHeader(http.StatusOK)
			return nil
		})
	serve := func(tenant string) (int, error) {
		req := httptest.NewRequest(http.MethodGet, "/v1/tests", nil)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Principal{TenantID: tenant}))
		recorder := httptest.NewRecorder()
		err := read(recorder, req)
		return recorder.Code, err
	}
	return srv, serve, &replayed
}

func spoolFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// FX-48 (F33): a replica that dies mid-failover used to lose every deferred
// sensitive-read audit event it held. Now each is sealed and synced before
// the read is served, and the next process replays the ones not yet
// appended, under their original deferral IDs, then retires the files.
func TestAuditSpoolReplaysDeferredReadsAfterARestart(t *testing.T) {
	withSpoolKey(t)
	dir := t.TempDir()
	first, serve, firstReplayed := spoolServer(t, dir)
	for _, tenant := range []string{spoolTenantA, spoolTenantB, spoolTenantA} {
		if code, err := serve(tenant); err != nil || code != http.StatusOK {
			t.Fatalf("a sensitive read during the failover was not served: %d %v", code, err)
		}
	}
	if first.deferredAudit.pending() != 3 || len(spoolFiles(t, dir)) != 1 {
		t.Fatalf("pending=%d files=%v", first.deferredAudit.pending(), spoolFiles(t, dir))
	}
	// The writer returns long enough to append one event, then the process dies.
	allowed := 1
	record := first.routeAuditReplay
	first.routeAuditReplay = func(ctx context.Context, tenant, actor, action, target string, data map[string]any) error {
		if allowed == 0 {
			return readOnlyRefusal()
		}
		allowed--
		return record(ctx, tenant, actor, action, target, data)
	}
	if n := first.FlushDeferredAudit(t.Context()); n != 1 || len(*firstReplayed) != 1 {
		t.Fatalf("first process appended %d", n)
	}
	firstID, _ := (*firstReplayed)[0].data["deferral_id"].(string)

	second, _, replayed := spoolServer(t, dir)
	if second.deferredAudit.pending() != 2 {
		t.Fatalf("the restarted process recovered %d events, want the 2 not yet appended", second.deferredAudit.pending())
	}
	if n := second.FlushDeferredAudit(t.Context()); n != 2 {
		t.Fatalf("recovered events appended %d", n)
	}
	got := *replayed
	if len(got) != 2 || got[0].tenant != spoolTenantB || got[1].tenant != spoolTenantA {
		t.Fatalf("recovered events out of order or misattributed: %+v", got)
	}
	ids := map[string]bool{firstID: true}
	for _, event := range got {
		id, _ := event.data["deferral_id"].(string)
		if id == "" || ids[id] || event.data["deferral_recovered_after_restart"] != true ||
			event.action == "" || event.target == "" || event.data["deferred_at"] == nil {
			t.Fatalf("recovered event lost its identity: %+v", event)
		}
		ids[id] = true
	}
	if files := spoolFiles(t, dir); len(files) != 0 {
		t.Fatalf("drained spool left files: %v", files)
	}
}

// Changing, re-attributing or forging a complete frame is refused: only the
// frames before it replay, and the file stays for investigation. A frame cut
// short at the end (a crash mid-append, whose read was never served) is not
// tampering and is skipped.
func TestAuditSpoolRefusesTamperedFramesAndSkipsATornTail(t *testing.T) {
	torn := append(binary.BigEndian.AppendUint32(nil, 500), []byte(`{"seq":4`)...)
	for _, tc := range []struct {
		name      string
		change    func(frames [][]byte) [][]byte
		tail      []byte
		recovered int
		rejected  bool
	}{
		{"intact", func(f [][]byte) [][]byte { return f }, nil, 3, false},
		{"torn tail", func(f [][]byte) [][]byte { return f }, torn, 3, false},
		{"changed sealed text", func(f [][]byte) [][]byte {
			return rewriteFrame(f, 1, func(frame map[string]any) {
				sealed := frame["sealed"].(string)
				frame["sealed"] = sealed[:len(sealed)-4] + "AAAA"
			})
		}, nil, 1, true},
		{"re-attributed tenant", func(f [][]byte) [][]byte {
			return rewriteFrame(f, 1, func(frame map[string]any) { frame["tenant"] = spoolTenantA })
		}, nil, 1, true},
		{"forged plaintext", func(f [][]byte) [][]byte {
			return rewriteFrame(f, 1, func(frame map[string]any) {
				frame["sealed"] = `{"deferral_id":"forged:1","action":"access.read","at":"2026-12-21T00:00:00Z"}`
			})
		}, nil, 1, true},
		{"reordered", func(f [][]byte) [][]byte { return [][]byte{f[0], f[2], f[1]} }, nil, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withSpoolKey(t)
			dir := t.TempDir()
			_, serve, _ := spoolServer(t, dir)
			for _, tenant := range []string{spoolTenantA, spoolTenantB, spoolTenantA} {
				if _, err := serve(tenant); err != nil {
					t.Fatal(err)
				}
			}
			files := spoolFiles(t, dir)
			path := filepath.Join(dir, files[0])
			if err := os.WriteFile(path, append(joinFrames(tc.change(splitFrames(t, path))), tc.tail...), 0o600); err != nil {
				t.Fatal(err)
			}
			second, _, _ := spoolServer(t, dir)
			if second.deferredAudit.pending() != tc.recovered {
				t.Fatalf("recovered %d events, want %d", second.deferredAudit.pending(), tc.recovered)
			}
			rejected := false
			for _, name := range spoolFiles(t, dir) {
				rejected = rejected || strings.HasSuffix(name, ".rejected")
			}
			if rejected != tc.rejected ||
				second.metrics.Counter(metricAuditSpoolRejected, "").Value() != map[bool]uint64{true: 1}[tc.rejected] {
				t.Fatalf("rejected=%v files=%v", rejected, spoolFiles(t, dir))
			}
		})
	}
}

// A spool that cannot be written refuses the read instead of serving it on
// an event a crash would lose; without the envelope key the spool refuses to
// run at all rather than write plaintext.
func TestAuditSpoolFailsClosed(t *testing.T) {
	withSpoolKey(t)
	dir := filepath.Join(t.TempDir(), "spool")
	srv, serve, _ := spoolServer(t, dir)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := serve(spoolTenantA); err == nil || srv.deferredAudit.pending() != 0 ||
		srv.metrics.Counter(metricAuditSpoolFailed, "").Value() != 1 {
		t.Fatalf("a read was served without its durable audit event: %v", err)
	}
	tenantcrypto.Reset()
	if err := testServer(nil).WithAuditSpool(t.Context(), t.TempDir()); !errors.Is(err, errAuditSpoolNeedsKey) {
		t.Fatalf("a keyless spool started: %v", err)
	}
}

func splitFrames(t *testing.T, path string) [][]byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var frames [][]byte
	for len(raw) >= 4 {
		size := binary.BigEndian.Uint32(raw)
		frames = append(frames, raw[4:4+size])
		raw = raw[4+size:]
	}
	return frames
}

func joinFrames(frames [][]byte) []byte {
	var out []byte
	for _, frame := range frames {
		out = binary.BigEndian.AppendUint32(out, uint32(len(frame)))
		out = append(out, frame...)
	}
	return out
}

func rewriteFrame(frames [][]byte, index int, change func(map[string]any)) [][]byte {
	var frame map[string]any
	if err := json.Unmarshal(frames[index], &frame); err != nil {
		panic(err)
	}
	change(frame)
	body, err := json.Marshal(frame)
	if err != nil {
		panic(err)
	}
	out := append([][]byte(nil), frames...)
	out[index] = body
	return out
}
