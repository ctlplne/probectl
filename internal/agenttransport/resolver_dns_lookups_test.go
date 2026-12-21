// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agenttransport

import (
	"bytes"
	"math"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/threat/dnstap"
)

func lookupMinuteFixture(now time.Time) *agentv1.ResolverDNSLookups {
	from := now.UTC().Truncate(time.Minute).Add(-2 * time.Minute)
	return &agentv1.ResolverDNSLookups{ConfiguredRef: "lab-resolver", FromUnixNanos: from.UnixNano(), Dropped: 3,
		Lookups: []*agentv1.ResolverDNSLookup{{
			ClientAddress: netip.MustParseAddr("10.1.2.3").AsSlice(), Name: "example.lab",
			ObservedUnixNanos: from.Add(10 * time.Second).UnixNano(), FirstLabelEntropy: 3.9, FirstLabelLength: 16,
			QnameBytes: 36, NameToken: bytes.Repeat([]byte{1}, 8), SubdomainToken: bytes.Repeat([]byte{2}, 8),
		}}}
}

// FX-48 (F37): a lookup minute becomes the detectors' observations as sent,
// the client address as the source and the features as computed on the
// resolver host.
func TestResolverLookupsBecomeDetectorObservations(t *testing.T) {
	now := time.Now()
	raw := lookupMinuteFixture(now)
	from, obs, err := parseResolverDNSLookups(raw, now)
	if err != nil || !from.Equal(time.Unix(0, raw.FromUnixNanos)) || len(obs) != 1 {
		t.Fatalf("parse = %v, %+v, %v", from, obs, err)
	}
	o := obs[0]
	if o.Source != "10.1.2.3" || o.QName != "example.lab" || !o.At.Equal(time.Unix(0, raw.Lookups[0].ObservedUnixNanos)) ||
		o.Features == nil || o.Features.FirstLabelEntropy != 3.9 || o.Features.FirstLabelLength != 16 || o.Features.QNameBytes != 36 ||
		o.Features.NameToken != string(bytes.Repeat([]byte{1}, 8)) || o.Features.SubdomainToken != string(bytes.Repeat([]byte{2}, 8)) {
		t.Fatalf("observation = %+v (%+v)", o, o.Features)
	}
	// A minute the listener only counted drops for still parses.
	empty := lookupMinuteFixture(now)
	empty.Lookups = nil
	if _, obs, err := parseResolverDNSLookups(empty, now); err != nil || len(obs) != 0 {
		t.Fatalf("all-dropped minute: %v, %v", obs, err)
	}
}

// D-65 is enforced where the lookups arrive: a name that is more than its
// registered domain (a raw name) is refused, as is anything outside the
// bounds the listener keeps.
func TestResolverLookupsRefuseRawNamesAndBrokenBounds(t *testing.T) {
	now := time.Now()
	for name, mutate := range map[string]func(*agentv1.ResolverDNSLookups){
		"raw name":       func(r *agentv1.ResolverDNSLookups) { r.Lookups[0].Name = "qx7k2lm9wp.rendezvous.example.lab" },
		"templated name": func(r *agentv1.ResolverDNSLookups) { r.Lookups[0].Name = "{id}.example.lab" },
		"placeholder":    func(r *agentv1.ResolverDNSLookups) { r.Lookups[0].Name = "{redacted}" },
		"empty name":     func(r *agentv1.ResolverDNSLookups) { r.Lookups[0].Name = "" },
		"bad address":    func(r *agentv1.ResolverDNSLookups) { r.Lookups[0].ClientAddress = []byte{1, 2, 3} },
		"mapped address": func(r *agentv1.ResolverDNSLookups) {
			r.Lookups[0].ClientAddress = netip.MustParseAddr("::ffff:10.1.2.3").AsSlice()
		},
		"short token":         func(r *agentv1.ResolverDNSLookups) { r.Lookups[0].NameToken = []byte{1} },
		"long token":          func(r *agentv1.ResolverDNSLookups) { r.Lookups[0].SubdomainToken = bytes.Repeat([]byte{1}, 32) },
		"nan entropy":         func(r *agentv1.ResolverDNSLookups) { r.Lookups[0].FirstLabelEntropy = math.NaN() },
		"entropy above bytes": func(r *agentv1.ResolverDNSLookups) { r.Lookups[0].FirstLabelEntropy = 8.5 },
		"no first label":      func(r *agentv1.ResolverDNSLookups) { r.Lookups[0].FirstLabelLength = 0 },
		"name over 255":       func(r *agentv1.ResolverDNSLookups) { r.Lookups[0].QnameBytes = 256 },
		"name under domain":   func(r *agentv1.ResolverDNSLookups) { r.Lookups[0].QnameBytes = 3 },
		"before the minute":   func(r *agentv1.ResolverDNSLookups) { r.Lookups[0].ObservedUnixNanos = r.FromUnixNanos - 1 },
		"after the minute": func(r *agentv1.ResolverDNSLookups) {
			r.Lookups[0].ObservedUnixNanos = r.FromUnixNanos + int64(time.Minute)
		},
		"unaligned minute": func(r *agentv1.ResolverDNSLookups) { r.FromUnixNanos += int64(time.Second) },
		"future minute": func(r *agentv1.ResolverDNSLookups) {
			r.FromUnixNanos += int64(10 * time.Minute)
			r.Lookups[0].ObservedUnixNanos += int64(10 * time.Minute)
		},
		"stale minute": func(r *agentv1.ResolverDNSLookups) {
			r.FromUnixNanos -= int64(4 * time.Hour)
			r.Lookups[0].ObservedUnixNanos -= int64(4 * time.Hour)
		},
		"bad source ref": func(r *agentv1.ResolverDNSLookups) { r.ConfiguredRef = "" },
		"nothing in it":  func(r *agentv1.ResolverDNSLookups) { r.Lookups, r.Dropped = nil, 0 },
		"one client over its bound": func(r *agentv1.ResolverDNSLookups) {
			for range dnstap.MaxLookupsPerClient {
				r.Lookups = append(r.Lookups, proto.Clone(r.Lookups[0]).(*agentv1.ResolverDNSLookup))
			}
		},
		"unknown field": func(r *agentv1.ResolverDNSLookups) {
			r.Lookups[0].ProtoReflect().SetUnknown([]byte{0xf8, 0x01, 0x01})
		},
	} {
		raw := lookupMinuteFixture(now)
		mutate(raw)
		if _, _, err := parseResolverDNSLookups(raw, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A retried minute is answered from the first receipt, and the cache keeps
// only its newest entries.
func TestLookupReplayCacheAnswersRetriesAndStaysBounded(t *testing.T) {
	c := newLookupReplayCache(2)
	c.put("a", &agentv1.ResolverDNSLookupsReceipt{Lookups: 5, Signals: 1})
	got, ok := c.get("a")
	if !ok || got.Lookups != 5 || got.Signals != 1 {
		t.Fatalf("receipt = %+v, %v", got, ok)
	}
	got.Signals = 9 // a caller's copy never changes the kept receipt
	if again, _ := c.get("a"); again.Signals != 1 {
		t.Fatal("the kept receipt changed through a returned copy")
	}
	c.put("b", &agentv1.ResolverDNSLookupsReceipt{Lookups: 1})
	c.put("c", &agentv1.ResolverDNSLookupsReceipt{Lookups: 2})
	if _, ok := c.get("a"); ok {
		t.Fatal("the oldest receipt outlived the bound")
	}
	if _, ok := c.get("c"); !ok {
		t.Fatal("the newest receipt was evicted")
	}
	var none *lookupReplayCache
	none.put("x", &agentv1.ResolverDNSLookupsReceipt{})
	if _, ok := none.get("x"); ok {
		t.Fatal("a nil cache answered")
	}
}
