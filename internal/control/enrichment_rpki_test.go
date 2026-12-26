// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/config"
)

func TestBuildRPKIEnrichmentKeepsLocalCompleteSourceAndUnavailableHealth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "validator.json")
	cfg := &config.Config{FlowEnrichRPKIFile: path, FlowEnrichRPKIMaxAge: time.Hour, FlowEnrichRPKIMemoryBytes: 2 << 30, FlowEnrichRPKIWorkUnits: 8 << 30, FlowEnrichCacheMax: 16}
	for _, body := range []string{"", `{"roas":[`, `{"roas":[]}`, fmt.Sprintf(`{"metadata":{"generated":%d},"roas":[]}`, time.Now().Add(-2*time.Hour).Unix())} {
		if body != "" {
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		en, ok := BuildEnrichment(cfg, statusQuietLog())
		if !ok || len(en.Status()) != 1 || en.Status()[0].Health.Status != "unavailable" || en.RPKI(time.Now()).Current {
			t.Fatal("missing/partial/stale validator source was hidden or established authority", ok, en.Status())
		}
	}
	if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"metadata":{"generated":%d},"roas":[{"prefix":"192.0.2.0/24","maxLength":32,"asn":4294967295}]}`, time.Now().Unix())), 0o600); err != nil {
		t.Fatal(err)
	}
	en, ok := BuildEnrichment(cfg, statusQuietLog())
	if !ok || len(en.Status()) != 1 || en.Status()[0].Health.Status != "ok" {
		t.Fatal("local validator source was not registered independently", en.Status())
	}
	origin := ^uint32(0)
	verdict, proof, err := en.RPKI(time.Now()).Validate(t.Context(), netip.MustParsePrefix("192.0.2.0/25"), &origin, 1<<20, 1<<20)
	if err != nil || verdict != "valid" || len(proof) != 1 {
		t.Fatal("configured source lost complete original validator evidence", verdict, proof, err)
	}
}

// A validator writes a new export every few minutes, and probectl read the first one only: two hours after its start no
// route was compared with a signed origin any more.
func TestTheValidatorFileIsReadAgainWhenItChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "validator.json")
	write := func(body string) { // as a validator does it, whole
		t.Helper()
		if err := os.WriteFile(path+".new", []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
	}
	export := func(origin int, age time.Duration) string {
		return fmt.Sprintf(`{"metadata":{"generated":%d},"roas":[{"prefix":"192.0.2.0/24","maxLength":24,"asn":%d}]}`, time.Now().Add(-age).Unix(), origin)
	}
	write(export(64500, 2*time.Hour))
	cfg := &config.Config{FlowEnrichRPKIFile: path, FlowEnrichRPKIMaxAge: time.Hour, FlowEnrichRPKIMemoryBytes: 2 << 30, FlowEnrichRPKIWorkUnits: 8 << 30, FlowEnrichCacheMax: 16}
	en, _ := BuildEnrichment(cfg, statusQuietLog())
	followed := make(chan error, 1)
	ctx, stop := context.WithCancel(t.Context())
	go func() { followed <- FollowRPKIFile(ctx, 10*time.Millisecond, en, cfg, statusQuietLog()) }()
	verdict := func(origin uint32) string {
		out, _, err := en.RPKI(time.Now()).Validate(t.Context(), netip.MustParsePrefix("192.0.2.0/24"), &origin, 1<<20, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	expect := func(when string, origin uint32, want string) {
		t.Helper()
		var got string
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			if got = verdict(origin); got == want {
				return
			}
		}
		t.Fatalf("%s AS%d is %s, want %s", when, origin, got, want)
	}
	health := ValidatorFileHealth(en)
	expect("with a list that is too old", 64500, "unknown")
	if h := health(); h.Status != "failed" || !h.OwnFile || !strings.Contains(h.Detail, "The list was made at ") {
		t.Errorf("the console says of an old list %+v", h)
	}
	write(export(64500, 0))
	expect("with a new list", 64500, "valid")
	if h := health(); h.Status != "ok" || !h.OwnFile || h.Items != 1 || h.Detail != "" {
		t.Errorf("the console says of a good list %+v", h)
	}
	write(export(64501, time.Minute))
	expect("with the next one", 64500, "invalid")
	write(`{"roas":[`)
	time.Sleep(100 * time.Millisecond)
	expect("after a file that nobody can read", 64501, "valid")
	write(export(64502, 0))
	expect("with a good one again", 64502, "valid")
	stop()
	if err := <-followed; err != nil {
		t.Fatal(err)
	}
}

// A source of names that a setting chose said "starting" for ever, whichever it was.
func TestTheConsoleKnowsHowTheNamesOfNetworksGetOn(t *testing.T) {
	file := filepath.Join(t.TempDir(), "asn.csv")
	if err := os.WriteFile(file, []byte("192.0.2.0/24,64500,Example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		cfg    config.Config
		status string
		own    bool
	}{
		"a file":                 {config.Config{FlowEnrichASNFile: file}, "ok", true},
		"a file that is no more": {config.Config{FlowEnrichASNFile: file + ".gone"}, "failed", true},
		"the lookup":             {config.Config{FlowEnrichASN: true}, "ok", false},
	} {
		c.cfg.FlowEnrichCacheMax = 16
		en, _ := BuildEnrichment(&c.cfg, statusQuietLog())
		if h := PublicNetworksHealth(&c.cfg, en)(); h.Status != c.status || h.OwnFile != c.own || (h.Detail == "") != (c.status == "ok") {
			t.Errorf("%s: %+v", name, h)
		}
	}
}
