// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"context"
	"errors"
	"testing"

	"github.com/ctlplne/probectl/internal/ebpf/l7"
)

// D-43 S2: a live full-mode source must detach after staleFloorGrace failed
// floor checks. Its kernel window is still full, so a userspace metadata
// fallback could expose a body continuation. Buffered records are minimized
// to metadata before they leave the agent.
func TestD43StaleFloorStopsFullMode(t *testing.T) {
	_ = recordLiveStarts(t)
	cfg := consentedConfig()
	cfg.L7CaptureRedaction = RedactFull
	cp := &fakeControlPlane{floor: "full"}
	a := d43Agent(t, cfg, cp)
	if a.l7mode != RedactFull {
		t.Fatalf("full opt-in did not start under full: %q", a.l7mode)
	}
	// A call parsed and buffered under full, before the outage.
	a.agg.ObserveL7(L7Record{TenantID: d43Tenant, Call: l7.Call{Protocol: "http1", Method: "GET", Resource: "/patients/48213", Status: "200"}})

	cp.mu.Lock()
	cp.floor, cp.err = "metadata", errors.New("control plane unreachable")
	cp.mu.Unlock()
	for i := 1; i < staleFloorGrace; i++ {
		a.refreshL7Floor(context.Background())
		if a.l7mode != RedactFull {
			t.Fatalf("fell back after %d failed checks, before the documented grace of %d", i, staleFloorGrace)
		}
	}
	if !a.refreshL7Floor(context.Background()) {
		t.Fatal("stale full-mode source was not stopped")
	}
	if a.l7mode != "" || a.L7CaptureActive() {
		t.Fatalf("after a stale floor: mode=%q active=%v, want stopped", a.l7mode, a.L7CaptureActive())
	}
	if got := a.reminimize(a.agg.DrainL7()); len(got) != 1 || got[0].Call.Resource != "/patients/{id}" {
		t.Fatalf("buffered record left the agent as %+v, want it re-minimized to metadata", got)
	}

	// A fresh floor cannot re-enable a detached source without reattachment.
	cp.mu.Lock()
	cp.floor, cp.err, cp.reportErr = "full", nil, errors.New("cannot record")
	cp.mu.Unlock()
	a.refreshL7Floor(context.Background())
	if a.l7mode != "" {
		t.Fatalf("restored %q without reattachment", a.l7mode)
	}
	cp.mu.Lock()
	cp.reportErr = nil
	cp.mu.Unlock()
	a.refreshL7Floor(context.Background())
	if a.l7mode != "" {
		t.Fatalf("fresh full floor silently restored the detached source: %q", a.l7mode)
	}
}

func TestD43RecoveredFloorCannotWidenAnAttachedLengthOnlySource(t *testing.T) {
	rec := recordLiveStarts(t)
	cfg := consentedConfig()
	cfg.L7CaptureRedaction = RedactFull
	cp := &fakeControlPlane{err: errors.New("floor unavailable")}
	a := d43Agent(t, cfg, cp)
	if len(rec.starts) != 1 || rec.starts[0] != RedactLengthOnly || a.l7mode != RedactLengthOnly {
		t.Fatalf("unavailable floor started %v under %q, want one length-only source", rec.starts, a.l7mode)
	}
	cp.mu.Lock()
	cp.floor, cp.err = RedactFull, nil
	cp.mu.Unlock()
	a.refreshL7Floor(context.Background())
	if a.l7mode != RedactLengthOnly || a.posture().GetEffectiveMode() != RedactLengthOnly || !a.L7PayloadSuppressed() {
		t.Fatalf("recovered floor widened a fixed zero-window source: mode=%q posture=%+v", a.l7mode, a.posture())
	}
}

// A tightened floor applies to records already buffered, not only to new ones.
func TestD43TightenedFloorReminimizesBufferedRecords(t *testing.T) {
	_ = recordLiveStarts(t)
	cfg := consentedConfig()
	cfg.L7CaptureRedaction = RedactHeaders
	cp := &fakeControlPlane{floor: "headers"}
	a := d43Agent(t, cfg, cp)
	a.agg.ObserveL7(L7Record{TenantID: d43Tenant, Call: l7.Call{Protocol: "http1", Method: "GET", Resource: "/patients/48213", Status: "200"}})
	cp.floor = "length"
	if !a.refreshL7Floor(context.Background()) {
		t.Fatal("a length floor did not stop headers capture")
	}
	if got := a.reminimize(a.agg.DrainL7()); len(got) != 0 {
		t.Fatalf("buffered records left the agent under a length floor: %+v", got)
	}
}
