// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package collectorlink

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfigSaysWhatIsMissing(t *testing.T) {
	good := Config{APIURL: "https://probectl.test:8443", TokenFile: "/token"}
	if err := good.Validate("senders", "flow.senders.collect"); err != nil || good.Interval != defaultInterval {
		t.Fatalf("a complete link: %v, every %s", err, good.Interval)
	}
	for want, cfg := range map[string]Config{
		"senders.api_url must":           {APIURL: "http://probectl.test", TokenFile: "/token"},
		"senders.api_url":                {APIURL: "https://name:password@probectl.test", TokenFile: "/token"},
		"only flow.senders.collect":      {APIURL: "https://probectl.test"},
		"senders.interval must be at le": {APIURL: "https://probectl.test", TokenFile: "/token", Interval: time.Second},
	} {
		if err := cfg.Validate("senders", "flow.senders.collect"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", cfg, err, want)
		}
	}
	if _, err := New(Config{APIURL: "https://probectl.test", CAFile: filepath.Join(t.TempDir(), "none.crt")}); err == nil {
		t.Error("a CA file that is not there was accepted")
	}
}

// The control plane is only trusted by its certificate, the token is read again
// for every question, and only a success is an answer.
func TestPost(t *testing.T) {
	want := "first"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+want || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"answer":42}`))
	}))
	defer server.Close()
	dir := t.TempDir()
	ca, token := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token")
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	write(token, []byte("first\n"))
	link, err := New(Config{APIURL: server.URL + "/", CAFile: ca, TokenFile: token})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var got struct{ Answer int }
	if err := link.Post(ctx, "/work", map[string]string{"q": "?"}, &got); err != nil || got.Answer != 42 {
		t.Fatalf("answer %+v, %v", got, err)
	}
	want = "second"
	if err := link.Post(ctx, "/work", nil, nil); err == nil || !strings.Contains(err.Error(), "/work: HTTP 401") {
		t.Fatalf("a refusal: %v", err)
	}
	write(token, []byte("second"))
	if err := link.Post(ctx, "/work", nil, nil); err != nil {
		t.Fatalf("a rotated token: %v", err)
	}
	write(token, []byte(" \n"))
	if err := link.Post(ctx, "/work", nil, nil); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("an empty token file: %v", err)
	}
	if err := os.Remove(token); err != nil {
		t.Fatal(err)
	}
	if err := link.Post(ctx, "/work", nil, nil); err == nil || strings.Contains(err.Error(), "second") {
		t.Fatalf("a missing token file: %v", err)
	}

	stranger, err := New(Config{APIURL: server.URL, TokenFile: token})
	if err != nil {
		t.Fatal(err)
	}
	write(token, []byte("second"))
	if err := stranger.Post(ctx, "/work", nil, nil); err == nil {
		t.Fatal("a certificate that nobody vouches for was accepted")
	}
}
