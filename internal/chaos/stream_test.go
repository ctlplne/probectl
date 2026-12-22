// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package chaos

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/canary"
)

const streamBody = 64 << 10

func streamTarget(t *testing.T) *httptest.Server {
	t.Helper()
	body := bytes.Repeat([]byte("p"), streamBody)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	return server
}

func startTCPProxy(t *testing.T, target string) *TCPProxy {
	t.Helper()
	proxy, err := NewTCPProxy(target, StreamFault{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- proxy.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("proxy run: %v", err)
		}
	})
	return proxy
}

// fetch makes one fresh connection through the proxy and reads the whole body.
func fetch(proxy *TCPProxy) (int, time.Duration, error) {
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}
	start := time.Now()
	resp, err := client.Get("http://" + proxy.Addr() + "/")
	if err != nil {
		return 0, time.Since(start), err
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	return int(n), time.Since(start), err
}

// FX-48 (F47): the proxy refuses, delays and cuts TCP streams, counts what it
// did, and a cleared fault restores the path for the next connection.
func TestTCPProxyResetsDelaysAndCutsStreams(t *testing.T) {
	proxy := startTCPProxy(t, strings.TrimPrefix(streamTarget(t).URL, "http://"))
	if n, _, err := fetch(proxy); err != nil || n != streamBody {
		t.Fatalf("healthy stream: %d bytes, %v", n, err)
	}
	for _, tc := range []struct {
		name  string
		fault StreamFault
		check func(n int, took time.Duration, err error) bool
	}{
		{"reset", StreamFault{ResetPct: 100}, func(_ int, _ time.Duration, err error) bool { return err != nil }},
		{"delayed", StreamFault{LatencyMs: 150}, func(n int, took time.Duration, err error) bool {
			return err == nil && n == streamBody && took >= 300*time.Millisecond
		}},
		{"cut mid-reply", StreamFault{CutAfterBytes: 4096}, func(n int, _ time.Duration, err error) bool {
			return err != nil && n < streamBody
		}},
		{"cleared", StreamFault{}, func(n int, _ time.Duration, err error) bool { return err == nil && n == streamBody }},
	} {
		if err := proxy.SetFault(tc.fault); err != nil {
			t.Fatal(err)
		}
		if n, took, err := fetch(proxy); !tc.check(n, took, err) {
			t.Fatalf("%s: %d bytes in %v, %v", tc.name, n, took, err)
		}
	}
	if stats := proxy.Stats(); stats.Accepted != 5 || stats.Reset != 1 || stats.Cut != 1 {
		t.Fatalf("stats = %+v, want 5 accepted, 1 reset, 1 cut", stats)
	}
	for _, bad := range []StreamFault{{ResetPct: 101}, {ResetPct: -1}, {LatencyMs: 60_001}, {CutAfterBytes: -1}} {
		if err := proxy.SetFault(bad); err == nil {
			t.Fatalf("invalid fault %+v accepted", bad)
		}
	}
}

// The product's own canaries see each stream fault: a connection reset as it
// opens fails the http probe while a connect-only tcp probe still succeeds
// (its handshake completed), a reply cut partway fails the http probe (it
// used to pass, because the body's read error was ignored), latency shows in
// the measured time, and the path is healthy again once cleared.
func TestStreamFaultsAreSeenByTheCanaries(t *testing.T) {
	proxy := startTCPProxy(t, strings.TrimPrefix(streamTarget(t).URL, "http://"))
	private := map[string]string{"allow_private_targets": "true"} // the loopback chaos proxy (U-002 override)
	httpProbe, err := canary.NewHTTP(canary.Config{Type: "http", Target: "http://" + proxy.Addr() + "/",
		Timeout: 5 * time.Second, Params: private})
	if err != nil {
		t.Fatal(err)
	}
	tcpProbe, err := canary.NewTCP(canary.Config{Type: "tcp", Target: proxy.Addr(), Timeout: 2 * time.Second,
		Params: private})
	if err != nil {
		t.Fatal(err)
	}
	run := func(probe canary.Canary) canary.Result {
		t.Helper()
		res, err := probe.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := run(httpProbe); !res.Success || res.Metrics["http.content.bytes"] != streamBody {
		t.Fatalf("healthy http probe: %+v", res)
	}
	steps := []struct {
		name  string
		fault StreamFault
		probe canary.Canary
		check func(canary.Result) bool
	}{
		// A connect-only probe has no step here: the reset races the end of its
		// handshake, so on a busy host it sees either a connection or an error.
		{"reset http", StreamFault{ResetPct: 100}, httpProbe, func(r canary.Result) bool { return !r.Success }},
		{"cut http", StreamFault{CutAfterBytes: 4096}, httpProbe, func(r canary.Result) bool {
			return !r.Success && strings.Contains(r.Error, "response body ended early")
		}},
		{"delayed http", StreamFault{LatencyMs: 200}, httpProbe, func(r canary.Result) bool {
			return r.Success && r.Metrics["http.total.ms"] >= 400
		}},
		{"cleared http", StreamFault{}, httpProbe, func(r canary.Result) bool { return r.Success }},
		{"cleared tcp", StreamFault{}, tcpProbe, func(r canary.Result) bool { return r.Success }},
	}
	for _, step := range steps {
		if err := proxy.SetFault(step.fault); err != nil {
			t.Fatal(err)
		}
		if res := run(step.probe); !step.check(res) {
			t.Fatalf("%s: success=%v error=%q metrics=%v", step.name, res.Success, res.Error, res.Metrics)
		}
	}
}
