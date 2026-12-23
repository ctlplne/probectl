// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package publicdata

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func wait(t *testing.T, what string, happened <-chan struct{}) {
	t.Helper()
	select {
	case <-happened:
	case <-time.After(5 * time.Second):
		t.Fatal("never happened: " + what)
	}
}

func TestALoopFetchesOnlyWhileItsSwitchIsOn(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	sw := NewSwitch(false)
	began, canceled, forgotten, ended := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		_ = sw.Loop(ctx, time.Hour, func(ctx context.Context) {
			began <- struct{}{}
			<-ctx.Done() // a download that takes long
			canceled <- struct{}{}
		}, func() { forgotten <- struct{}{} })
	}()
	select {
	case <-began:
		t.Fatal("it fetched while the switch was off")
	case <-time.After(50 * time.Millisecond):
	}
	for range 2 { // and it can be turned on again
		sw.Set(true)
		wait(t, "the first fetch after turning on", began)
		sw.Set(false)
		wait(t, "the running download is canceled", canceled)
		wait(t, "what was fetched is forgotten", forgotten)
	}
	stop()
	wait(t, "the loop ends with the server", ended)
}

func TestALoopFetchesAgainAtEachInterval(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	rounds := make(chan struct{})
	go func() {
		_ = NewSwitch(true).Loop(ctx, time.Millisecond, func(context.Context) { rounds <- struct{}{} }, func() {})
	}()
	for range 3 {
		wait(t, "another round", rounds)
	}
}

func TestAServerSettingWinsOverTheConsole(t *testing.T) {
	choices := []Choice{{Source: Outages, On: true, By: "ada"}, {Source: Threats, On: true, By: "ada"}, {Source: "unheard-of", On: true}}
	var failing error
	board := NewBoard(map[Source]bool{Threats: false, Routes: true}, func(context.Context) ([]Choice, error) { return choices, failing }, nil)
	on := func() string {
		var out []string
		for _, state := range board.States() {
			if state.On {
				out = append(out, string(state.Source))
			}
		}
		return strings.Join(out, " ")
	}
	if got := on(); got != "routes" {
		t.Fatalf("before anyone chose, %q is on, want only what a setting turns on", got)
	}
	if err := board.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := on(); got != "outages routes" {
		t.Fatalf("on: %q, want outages from the console and routes from the setting, and threats off as the setting says", got)
	}
	if !board.Fixed(Threats) || !board.Fixed(Routes) || board.Fixed(Outages) {
		t.Fatal("the board mixes up who decides")
	}
	failing = errors.New("the database is away")
	if err := board.Apply(t.Context()); err == nil || on() != "outages routes" {
		t.Fatalf("a failed read (%v) changed the switches to %q", err, on())
	}
	failing, choices = nil, nil
	if err := board.Apply(t.Context()); err != nil || on() != "routes" {
		t.Fatalf("a choice taken back (%v) left %q on", err, on())
	}
}

func TestAStateHasHealthOnlyWhileTheSourceIsOn(t *testing.T) {
	board := NewBoard(map[Source]bool{Outages: true}, nil, nil)
	for _, source := range []Source{Outages, Networks} {
		board.Watch(source, func() Health { return Health{Status: "ok", Items: 7} })
	}
	for _, state := range board.States() {
		want := Health{}
		if state.Source == Outages {
			want = Health{Status: "ok", Items: 7}
		}
		if state.Health != want {
			t.Errorf("%s: health %+v, want %+v", state.Source, state.Health, want)
		}
	}
	var none *Board
	if none.Switch(Outages).On() {
		t.Error("a missing switch is off")
	}
}

func TestAFullTableNeedsRoom(t *testing.T) {
	dir := t.TempDir()
	limit := func(name, value string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	missing := filepath.Join(dir, "missing")
	for _, tc := range []struct {
		name  string
		files []string
		says  string
	}{
		{"no limit file", []string{missing}, ""},
		{"no limit set", []string{limit("max", "max\n")}, ""},
		{"room enough", []string{limit("roomy", "2147483648\n")}, ""},
		{"too little", []string{missing, limit("small", "536870912\n")}, "the server may use only 512 MB"},
	} {
		err := roomFor(FullTableMemory, tc.files)
		if tc.says == "" && err != nil || tc.says != "" && (err == nil || !strings.Contains(err.Error(), tc.says)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.says)
		}
	}
}
