// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package canary

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

var callKey = bytes.Repeat([]byte{7}, 32)

func callTo(t *testing.T, addr string, key []byte, params map[string]string) Result {
	t.Helper()
	all := map[string]string{"allow_private_targets": "true", "duration_seconds": "1"}
	for name, value := range params {
		all[name] = value
	}
	c, err := NewVoice(Config{Type: "voice", Target: addr, Timeout: 300 * time.Millisecond, Params: all, CallKey: key})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func answerer(t *testing.T) *VoiceAnswerer {
	t.Helper()
	a, err := AnswerCalls("127.0.0.1", 0, 46, callKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a
}

// A call between two agents scores like one to an echo, with the packet sizes
// of a real call, for each codec.
func TestCallBetweenAgents(t *testing.T) {
	a := answerer(t)
	for codec, best := range map[string]float64{"g711": 4.0, "g729": 3.5} {
		res := callTo(t, a.Addr(), callKey, map[string]string{"codec": codec})
		if !res.Success || res.Type != voiceType {
			t.Fatalf("%s: a call to an answering agent failed: %+v", codec, res)
		}
		if res.Metrics["packets.sent"] != 50 || res.Metrics["packets.received"] != 50 || res.Metrics["voice.mos"] < best {
			t.Fatalf("%s: metrics = %v", codec, res.Metrics)
		}
	}
}

// An agent answers only its own tenant's agents, and a caller believes only
// the agent it called.
func TestCallsNeedTheTenantsKey(t *testing.T) {
	a := answerer(t)
	for name, key := range map[string][]byte{"another tenant": bytes.Repeat([]byte{8}, 32), "no key": nil} {
		res := callTo(t, a.Addr(), key, nil)
		if res.Success || res.Metrics["packets.received"] != 0 {
			t.Fatalf("%s: got answers: %+v", name, res)
		}
	}

	// Something else on that port, which echoes with a proof of its own.
	impostor, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer impostor.Close()
	go func() {
		packet := make([]byte, 2048)
		for {
			n, from, err := impostor.ReadFrom(packet)
			if err != nil {
				return
			}
			packet[rtpHeaderLen] ^= 1
			_, _ = impostor.WriteTo(packet[:n], from)
		}
	}()
	res := callTo(t, impostor.LocalAddr().String(), callKey, nil)
	if res.Success || res.Metrics["packets.received"] != 0 {
		t.Fatalf("believed an impostor: %+v", res)
	}
	if !strings.Contains(res.Error, "did not answer the call") || !strings.Contains(res.Error, "UDP port ") {
		t.Fatalf("error = %q, want what to check", res.Error)
	}
}

func TestAnswererWhereItListens(t *testing.T) {
	if _, err := AnswerCalls("127.0.0.1", 0, 46, nil); err == nil {
		t.Fatal("answered calls without a key")
	}
	a := answerer(t)
	_, port, err := net.SplitHostPort(a.Addr())
	if err != nil {
		t.Fatal(err)
	}
	taken, err := net.LookupPort("udp", port)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AnswerCalls("127.0.0.1", taken, 46, callKey); err == nil || !strings.Contains(err.Error(), port) {
		t.Fatalf("a port in use = %v, want an error that names it", err)
	}
	// The public address of a machine behind NAT is not its own: it then
	// listens on all of its addresses.
	behind, err := AnswerCalls("203.0.113.9", 0, 0, callKey)
	if err != nil {
		t.Fatal(err)
	}
	defer behind.Close()
	_, port, err = net.SplitHostPort(behind.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if res := callTo(t, net.JoinHostPort("127.0.0.1", port), callKey, nil); !res.Success {
		t.Fatalf("no answer on the machine's own address: %+v", res)
	}
}
