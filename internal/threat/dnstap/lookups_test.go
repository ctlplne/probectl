// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package dnstap

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/ctlplne/probectl/internal/l7redact"
)

// lookupFrame is a client response to client for name, answered at at, with
// the client's address in the query_address field resolvers set.
func lookupFrame(t *testing.T, client netip.Addr, name string, at time.Time) []byte {
	t.Helper()
	var reply dns.Msg
	reply.SetQuestion(dns.Fqdn(name), dns.TypeA)
	reply.Response, reply.Rcode = true, dns.RcodeNameError
	wire, err := reply.Pack()
	if err != nil {
		t.Fatal(err)
	}
	event := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 6)
	if client.IsValid() {
		event = protowire.AppendBytes(protowire.AppendTag(event, 4, protowire.BytesType), client.AsSlice())
	}
	event = protowire.AppendVarint(protowire.AppendTag(event, 12, protowire.VarintType), uint64(at.Unix()))
	event = protowire.AppendFixed32(protowire.AppendTag(event, 13, protowire.Fixed32Type), uint32(at.Nanosecond()))
	event = protowire.AppendBytes(protowire.AppendTag(event, 14, protowire.BytesType), wire)
	body := protowire.AppendBytes(protowire.AppendTag(nil, 14, protowire.BytesType), event)
	body = protowire.AppendVarint(protowire.AppendTag(body, 15, protowire.VarintType), 1)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

// FX-48 (F37), D-65: each client response becomes a lookup that keeps the
// client's address, the registered domain and the raw name's features; the
// raw labels are nowhere in it. Every frame still counts for pressure, and a
// frame without a client address counts without becoming a lookup.
func TestServeStreamLookupsReducesEachResponseOnTheResolverHost(t *testing.T) {
	at := time.Date(2026, 12, 20, 9, 0, 30, 0, time.UTC)
	client, v6 := netip.MustParseAddr("10.20.30.40"), netip.MustParseAddr("2001:db8::7")
	key := bytes.Repeat([]byte{3}, 32)
	var stream bytes.Buffer
	stream.Write(controlFrame(controlStart, contentType))
	stream.Write(lookupFrame(t, client, "Qx7k2Lm9Wp.rendezvous.example.lab", at))
	stream.Write(lookupFrame(t, v6, "mail.example.com", at))
	stream.Write(lookupFrame(t, netip.Addr{}, "no-client.example.lab", at))
	stream.Write(controlFrame(controlStop))
	var observed []ResolverObservation
	var lookups []ResolverLookup
	err := ServeStreamLookups(&pipe{Reader: bytes.NewReader(stream.Bytes())},
		func(o ResolverObservation) { observed = append(observed, o) }, key,
		func(l ResolverLookup) { lookups = append(lookups, l) })
	if err != nil || len(observed) != 3 {
		t.Fatalf("frames counted = %d, err %v", len(observed), err)
	}
	if len(lookups) != 2 {
		t.Fatalf("lookups = %+v", lookups)
	}
	first := lookups[0]
	want, _ := l7redact.ComputeDNSFeatures("Qx7k2Lm9Wp.rendezvous.example.lab.", key)
	if first.Client != client || first.Domain != "example.lab" || !first.At.Equal(at) ||
		first.Features.FirstLabelLength != 10 || first.Features.FirstLabelEntropy != want.FirstLabelEntropy ||
		!bytes.Equal(first.Features.NameToken, want.NameToken) || !bytes.Equal(first.Features.SubdomainToken, want.SubdomainToken) {
		t.Fatalf("lookup = %+v", first)
	}
	if lookups[1].Client != v6 || lookups[1].Domain != "example.com" {
		t.Fatalf("IPv6 lookup = %+v", lookups[1])
	}
	if printed := fmt.Sprintf("%+v", lookups); strings.Contains(printed, "Qx7k2Lm9Wp") || strings.Contains(printed, "rendezvous") || strings.Contains(printed, "mail") {
		t.Fatalf("a raw label left the frame: %s", printed)
	}
}

// A lookup minute is published once the grace after it has passed, oldest
// first; each client keeps at most MaxLookupsPerClient lookups in a minute and
// what the bound leaves out is counted. A lookup for a published minute, or
// far from the listener's clock, is left out.
func TestLookupMinutesAreBoundedPerClientAndPublishedInOrder(t *testing.T) {
	c := NewLookupCollector(5 * time.Second)
	base := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	busy, quiet := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	now := base.Add(90 * time.Second)
	for i := range MaxLookupsPerClient + 6 {
		c.Observe(ResolverLookup{Client: busy, Domain: "example.lab", At: base.Add(time.Duration(i) * time.Millisecond)}, now)
	}
	c.Observe(ResolverLookup{Client: quiet, Domain: "example.lab", At: base.Add(30 * time.Second)}, now)
	c.Observe(ResolverLookup{Client: quiet, Domain: "example.lab", At: base.Add(80 * time.Second)}, now)
	if got := c.Close(base.Add(time.Minute + 4*time.Second)); len(got) != 0 {
		t.Fatalf("published inside the grace: %+v", got)
	}
	got := c.Close(base.Add(time.Minute + 5*time.Second))
	if len(got) != 1 || !got[0].From.Equal(base) || len(got[0].Lookups) != MaxLookupsPerClient+1 || got[0].Dropped != 6 {
		t.Fatalf("first minute = %d published, %+v", len(got), got)
	}
	// Late for the published minute; far ahead of the clock; far behind it.
	c.Observe(ResolverLookup{Client: quiet, Domain: "example.lab", At: base.Add(59 * time.Second)}, now)
	c.Observe(ResolverLookup{Client: quiet, Domain: "example.lab", At: now.Add(time.Hour)}, now)
	c.Observe(ResolverLookup{Client: quiet, Domain: "example.lab", At: now.Add(-2 * time.Hour)}, now)
	got = c.Close(base.Add(3 * time.Minute))
	if len(got) != 1 || !got[0].From.Equal(base.Add(time.Minute)) || len(got[0].Lookups) != 1 || got[0].Dropped != 0 {
		t.Fatalf("second minute = %+v", got)
	}
	if again := c.Close(base.Add(10 * time.Minute)); len(again) != 0 {
		t.Fatalf("published twice: %+v", again)
	}
}

// The minute bound holds whatever the number of clients.
func TestLookupMinuteBoundHoldsAcrossClients(t *testing.T) {
	c := NewLookupCollector(time.Second)
	base := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	now := base.Add(30 * time.Second)
	for i := range MaxLookupsPerMinute + 10 {
		client := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		c.Observe(ResolverLookup{Client: client, Domain: "example.lab", At: base}, now)
	}
	got := c.Close(base.Add(2 * time.Minute))
	if len(got) != 1 || len(got[0].Lookups) != MaxLookupsPerMinute || got[0].Dropped != 10 {
		t.Fatalf("minute = %d lookups, %d dropped", len(got[0].Lookups), got[0].Dropped)
	}
}
