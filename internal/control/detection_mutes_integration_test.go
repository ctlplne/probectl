// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/siem"
	"github.com/ctlplne/probectl/internal/store"
)

type siemTenants struct{ sent map[string]int }

func (s *siemTenants) Enqueue(_ context.Context, e siem.Event) error {
	s.sent[e.TenantID]++
	return nil
}

// A mute silences what it names, for the tenant that asked, in every output, and
// only until it ends.
func TestDetectionMuteSilencesOneTenantUntilItEnds(t *testing.T) {
	h, db := setupAPI(t)
	pool, log := db.Pool(), intelTestLog()
	red, blue := freshTenant(t, db, "mute-red"), freshTenant(t, db, "mute-blue")
	sent := &siemTenants{sent: map[string]int{}}
	correlator := incident.NewCorrelator(pgIncidentStore{pool: pool}, 10*time.Minute, log)
	consumer := NewIOCConsumer(nil, correlator, loadedIOCStore(), log).WithSIEM(sent).WithMutes(store.NewDetectionMuted(pool))
	see := func(address string) {
		t.Helper()
		for _, tenant := range []string{red, blue} {
			if err := consumer.SinkResult(t.Context(), &resultv1.Result{TenantId: tenant, CanaryType: "icmp", ServerAddress: address, StartTimeUnixNano: time.Now().UnixNano()}); err != nil {
				t.Fatal(err)
			}
		}
	}
	listed := func(tenant string) (entities []string) {
		t.Helper()
		rec := apiReq(t, h, http.MethodGet, "/v1/threat/detections", tenant, nil)
		var page struct {
			Items []struct {
				Entity string `json:"entity"`
			} `json:"items"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &page) != nil {
			t.Fatalf("detections = %d %s", rec.Code, rec.Body)
		}
		for _, item := range page.Items {
			entities = append(entities, item.Entity)
		}
		return entities
	}
	mute := func(tenant string, body map[string]any) store.DetectionMute {
		t.Helper()
		rec := apiReq(t, h, http.MethodPost, "/v1/threat/mutes", tenant, body)
		var m store.DetectionMute
		if rec.Code != http.StatusCreated || json.Unmarshal(rec.Body.Bytes(), &m) != nil {
			t.Fatalf("mute = %d %s", rec.Code, rec.Body)
		}
		return m
	}

	// The CIDR entry names the target; the kind stays open.
	first := mute(red, map[string]any{"target": "198.51.100.0/24", "reason": "our own mail relay"})
	see("198.51.100.9:25")
	if got := listed(red); len(got) != 0 || sent.sent[red] != 0 {
		t.Errorf("the muted detection still reached red: %v, %d to its SIEM", got, sent.sent[red])
	}
	if got := listed(blue); len(got) != 1 || sent.sent[blue] != 1 {
		t.Errorf("red's mute touched blue: %v, %d to its SIEM", got, sent.sent[blue])
	}
	// A kind alone covers every target of that kind and nothing else.
	mute(red, map[string]any{"kind": "ioc.botnet_c2", "reason": "lab"})
	see("192.0.2.66")
	see("192.0.2.5")
	if got := listed(red); len(got) != 1 || got[0] != "192.0.2.5" {
		t.Errorf("after muting one kind red sees %v, want only the Tor exit", got)
	}
	// Both together need both.
	mute(red, map[string]any{"kind": "ioc.malware", "target": "Evil.Example", "reason": "sandbox"})
	see("evil.example")
	if got := listed(red); len(got) != 1 {
		t.Errorf("a kind and a target together did not mute: %v", got)
	}

	// Another tenant can neither read nor end it, and learns nothing from trying.
	if rec := apiReq(t, h, http.MethodGet, "/v1/threat/mutes", blue, nil); rec.Code != http.StatusOK || rec.Body.String() != "{\"items\":[]}\n" {
		t.Errorf("blue reads %s", rec.Body)
	}
	foreign := apiReq(t, h, http.MethodDelete, "/v1/threat/mutes/"+first.ID, blue, nil)
	missing := apiReq(t, h, http.MethodDelete, "/v1/threat/mutes/00000000-0000-0000-0000-00000000dead", blue, nil)
	if foreign.Code != http.StatusNotFound || missing.Code != http.StatusNotFound || dashboardErrorShape(t, foreign) != dashboardErrorShape(t, missing) {
		t.Errorf("foreign and missing mutes differ: %d %s, %d %s", foreign.Code, foreign.Body, missing.Code, missing.Body)
	}

	// Ended by hand, and by its own clock, the detection is raised again.
	if rec := apiReq(t, h, http.MethodDelete, "/v1/threat/mutes/"+first.ID, red, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("unmute = %d %s", rec.Code, rec.Body)
	}
	see("198.51.100.10:25")
	if got := listed(red); len(got) != 2 {
		t.Errorf("after the unmute red sees %v, want two", got)
	}
	renewed := mute(red, map[string]any{"kind": "ioc.botnet_c2", "reason": "lab, today only", "expires_at": time.Now().Add(time.Hour)})
	if _, err := pool.Exec(t.Context(), `UPDATE detection_mutes SET expires_at=now()-interval '1 second' WHERE id=$1`, renewed.ID); err != nil {
		t.Fatal(err)
	}
	see("192.0.2.66")
	if got := listed(red); len(got) != 3 {
		t.Errorf("after the mute expired red sees %v, want three", got)
	}

	for name, body := range map[string]map[string]any{
		"neither kind nor target": {"reason": "x"},
		"no reason":               {"kind": "ioc.spam"},
		"an unusable kind":        {"kind": "IOC; DROP", "reason": "x"},
		"an end in the past":      {"kind": "ioc.spam", "reason": "x", "expires_at": time.Now().Add(-time.Hour)},
	} {
		if rec := apiReq(t, h, http.MethodPost, "/v1/threat/mutes", red, body); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	page := apiReq(t, h, http.MethodGet, "/v1/audit?limit=200", red, nil)
	var trail struct {
		Items []struct {
			Action string `json:"action"`
		} `json:"items"`
	}
	if err := json.Unmarshal(page.Body.Bytes(), &trail); err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, e := range trail.Items {
		seen[e.Action]++
	}
	if seen["threat.mute"] != 4 || seen["threat.unmute"] != 1 {
		t.Errorf("audit holds %d mutes and %d unmutes, want 4 and 1", seen["threat.mute"], seen["threat.unmute"])
	}
}

// Losing the list of mutes must never lose a detection.
func TestADetectionIsRaisedWhenItsMutesCannotBeRead(t *testing.T) {
	sent := &siemTenants{sent: map[string]int{}}
	outputs := detectionOutputs{siem: sent, log: intelTestLog(), muted: func(context.Context, incident.Signal) (bool, error) { return true, errors.New("no database") }}
	if _, raised := outputs.raise(t.Context(), incident.Signal{TenantID: "red", Plane: "threat", Kind: "ndr.beaconing"}); !raised || sent.sent["red"] != 1 {
		t.Error("an unreadable mute hid the detection")
	}
}
