// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flow

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/collectorlink"
)

type fakeSenders struct {
	mu      sync.Mutex
	answer  []string
	err     error
	asked   int
	lastAsk SendersQuestion
}

func (f *fakeSenders) Senders(_ context.Context, q SendersQuestion) (SendersAnswer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked, f.lastAsk = f.asked+1, q
	return SendersAnswer{Senders: f.answer}, f.err
}

func (f *fakeSenders) say(err error, senders ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answer, f.err = senders, err
}

func consoleSendersConfig() *Config {
	cfg := Default()
	cfg.TenantID, cfg.AgentID = "tenant-a", "collector-1"
	cfg.NetFlow = ListenerConfig{Enabled: true, Listen: "127.0.0.1:0"}
	cfg.IPFIX.Enabled, cfg.SFlow.Enabled = false, false
	cfg.Senders = SendersConfig{Config: collectorlink.Config{APIURL: "https://probectl.test", TokenFile: "/dev/null"}}
	return cfg
}

// The console's list opens a listener to exactly the addresses on it: nobody
// before the first answer, nobody else after it, and the same ones while the
// console does not answer.
func TestConsoleSendersDecideWhoMaySend(t *testing.T) {
	cfg := consoleSendersConfig()
	cfg.NetFlow = ListenerConfig{Enabled: true, Listen: "0.0.0.0:0"} // needs no list of its own now
	c, err := New(cfg, &captureEmitter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	link := &fakeSenders{}
	c.WithConsoleSenders(link)
	allowed := func(ip string) bool {
		return c.sourceAllowed("netflow", &net.UDPAddr{IP: net.ParseIP(ip), Port: 2055})
	}
	ctx := context.Background()
	check := func(when string, want map[string]bool) {
		t.Helper()
		for ip, ok := range want {
			if allowed(ip) != ok {
				t.Errorf("%s: %s allowed = %v, want %v", when, ip, !ok, ok)
			}
		}
	}
	check("before the first answer", map[string]bool{"192.0.2.1": false, "127.0.0.1": false})

	link.say(nil, "192.0.2.1", "2001:db8::1", "10.0.0.0/8", "0.0.0.0", "224.0.0.1", "router.example")
	c.sendersOnce(ctx)
	check("with a list", map[string]bool{"192.0.2.1": true, "2001:db8::1": true, "10.0.0.1": false, "192.0.2.2": false, "224.0.0.1": false})

	link.say(errors.New("the control plane restarts"))
	c.sendersOnce(ctx)
	check("while the console does not answer", map[string]bool{"192.0.2.1": true, "192.0.2.2": false})

	link.say(nil, make([]string, MaxConsoleSenders+1)...)
	c.sendersOnce(ctx)
	check("after a list that is too long", map[string]bool{"192.0.2.1": true})

	link.say(nil)
	c.sendersOnce(ctx)
	check("after the router was removed", map[string]bool{"192.0.2.1": false})
}

func TestConsoleSendersAddToTheCollectorsOwnList(t *testing.T) {
	cfg := consoleSendersConfig()
	cfg.NetFlow.Listen, cfg.NetFlow.AllowedSources = "0.0.0.0:0", []string{"10.1.0.0/16"}
	c, err := New(cfg, &captureEmitter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	link := &fakeSenders{answer: []string{"192.0.2.1"}}
	c.WithConsoleSenders(link)
	c.sendersOnce(context.Background())
	for ip, want := range map[string]bool{"10.1.2.3": true, "192.0.2.1": true, "10.2.0.1": false} {
		if got := c.sourceAllowed("netflow", &net.UDPAddr{IP: net.ParseIP(ip)}); got != want {
			t.Errorf("%s allowed = %v, want %v", ip, got, want)
		}
	}
}

// A running collector asks at once, says where it listens, and takes a router's
// flow as soon as the answer has it.
func TestConsoleSendersReachARunningCollector(t *testing.T) {
	cfg := consoleSendersConfig()
	cfg.FlushInterval = 20 * time.Millisecond
	emitter := &captureEmitter{}
	c, err := New(cfg, emitter, nil)
	if err != nil {
		t.Fatal(err)
	}
	link := &fakeSenders{answer: []string{"127.0.0.1"}}
	c.WithConsoleSenders(link)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	packet := buildNF5(1000, uint32(time.Now().Unix()), 0, []nf5rec{{
		src: [4]byte{10, 0, 0, 1}, dst: [4]byte{10, 0, 0, 2}, pkts: 1, bytes: 64, proto: 6, sport: 1, dport: 2,
	}})
	deadline := time.Now().Add(10 * time.Second)
	for len(emitter.snapshot()) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("no record arrived: %+v", c.StatsSnapshot())
		}
		sendUDP(t, c.localAddr("netflow"), packet)
		time.Sleep(20 * time.Millisecond)
	}
	link.mu.Lock()
	defer link.mu.Unlock()
	if link.lastAsk.CollectorID != "collector-1" || len(link.lastAsk.Listeners) != 1 ||
		link.lastAsk.Listeners[0].Protocol != "netflow" || link.lastAsk.Listeners[0].Port == 0 {
		t.Fatalf("the collector said %+v", link.lastAsk)
	}
	if len(link.lastAsk.Addresses) != 0 {
		t.Fatalf("a loopback listener is reachable from nowhere else: %v", link.lastAsk.Addresses)
	}
}

func TestSendersConfig(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"plain http":             func(c *Config) { c.Senders.APIURL = "http://probectl.test" },
		"no token":               func(c *Config) { c.Senders.TokenFile = "" },
		"too often":              func(c *Config) { c.Senders.Interval = time.Second },
		"no list and no console": func(c *Config) { c.Senders = SendersConfig{}; c.NetFlow.Listen = "0.0.0.0:2055" },
	} {
		cfg := consoleSendersConfig()
		change(cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	cfg := consoleSendersConfig()
	env := map[string]string{
		"PROBECTL_FLOW_SENDERS_API_URL": "https://control.test", "PROBECTL_FLOW_SENDERS_CA_FILE": "/ca.crt",
		"PROBECTL_FLOW_SENDERS_TOKEN_FILE": "/token", "PROBECTL_FLOW_SENDERS_INTERVAL": "45s",
		"PROBECTL_FLOW_SENDERS_ADDRESS": "flows.example.com",
	}
	if err := cfg.applyEnv(func(k string) (string, bool) { v, ok := env[k]; return v, ok }); err != nil {
		t.Fatal(err)
	}
	want := SendersConfig{Address: "flows.example.com", Config: collectorlink.Config{
		APIURL: "https://control.test", CAFile: "/ca.crt", TokenFile: "/token", Interval: 45 * time.Second}}
	if !reflect.DeepEqual(cfg.Senders, want) {
		t.Fatalf("from the environment: %+v", cfg.Senders)
	}
	c, err := New(cfg, &captureEmitter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if q := c.sendersQuestion(); !reflect.DeepEqual(q.Addresses, []string{"flows.example.com"}) {
		t.Fatalf("addresses = %v, want the one that was set", q.Addresses)
	}
}

// The link carries the token in the header, never in the address, and an answer
// that is not a success is an error.
func TestSendersLinkOverHTTPS(t *testing.T) {
	status := http.StatusOK
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q SendersQuestion
		if r.Method != http.MethodPost || r.URL.String() != "/v1/flow-senders/work" ||
			r.Header.Get("Authorization") != "Bearer made-for-this-test" || json.NewDecoder(r.Body).Decode(&q) != nil || q.CollectorID != "collector-1" {
			t.Errorf("unexpected question: %s %s %+v", r.Method, r.URL, q)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"senders":["192.0.2.1"]}`))
	}))
	defer server.Close()
	dir := t.TempDir()
	ca, token := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("made-for-this-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link, err := NewSendersLink(SendersConfig{Config: collectorlink.Config{APIURL: server.URL + "/", CAFile: ca, TokenFile: token}})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := link.Senders(context.Background(), SendersQuestion{CollectorID: "collector-1"})
	if err != nil || !reflect.DeepEqual(answer.Senders, []string{"192.0.2.1"}) {
		t.Fatalf("answer = %+v, %v", answer, err)
	}
	status = http.StatusForbidden
	if _, err := link.Senders(context.Background(), SendersQuestion{CollectorID: "collector-1"}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("a refusal must be an error: %v", err)
	}
	if err := os.WriteFile(token, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := link.Senders(context.Background(), SendersQuestion{CollectorID: "collector-1"}); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("an empty token file must be an error: %v", err)
	}
}
