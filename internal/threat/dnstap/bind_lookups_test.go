// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package dnstap

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/l7redact"
)

// FX-48 (F37): stock BIND 9.20.31 wrote this capture (testdata) while an
// infected client (127.0.0.5) resolved 22 generated names under example.lab
// and tunneled 36 long subdomains under tunnel.lab, and an ordinary client
// (127.0.0.2) looked up www.example.lab 40 times. A dnstap file is a one-way
// Frame Streams stream, so the listener's own reader reduces it as it would
// the live socket: every response becomes a lookup carrying the client BIND
// recorded, only the registered domain, and the raw name's features.
func TestStockBINDCaptureReducesToLookups(t *testing.T) {
	capture, err := os.ReadFile("testdata/bind-9.20.31-lookups.dnstap")
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{5}, 32)
	responses := 0
	var lookups []ResolverLookup
	err = ServeStreamLookups(&pipe{Reader: bytes.NewReader(capture)}, func(o ResolverObservation) {
		if o.Selected {
			responses++
		}
	}, key, func(l ResolverLookup) { lookups = append(lookups, l) })
	if err != nil || responses != 98 || len(lookups) != 98 {
		t.Fatalf("responses %d, lookups %d, err %v", responses, len(lookups), err)
	}
	perClient := map[string]map[string]int{}
	generated, tunnelSubs, wwwTokens := 0, map[string]bool{}, map[string]bool{}
	for _, l := range lookups {
		client := l.Client.String()
		if perClient[client] == nil {
			perClient[client] = map[string]int{}
		}
		perClient[client][l.Domain]++
		switch {
		case client == "127.0.0.5" && l.Domain == "example.lab":
			if l.Features.FirstLabelEntropy >= 3.8 && l.Features.FirstLabelLength >= 10 {
				generated++
			}
		case client == "127.0.0.5" && l.Domain == "tunnel.lab":
			tunnelSubs[string(l.Features.SubdomainToken)] = true
			if l.Features.QNameBytes != 139 {
				t.Fatalf("tunnel lookup = %+v", l)
			}
		case client == "127.0.0.2":
			wwwTokens[string(l.Features.NameToken)] = true
		}
	}
	if fmt.Sprint(perClient) != "map[127.0.0.2:map[example.lab:40] 127.0.0.5:map[example.lab:22 tunnel.lab:36]]" {
		t.Fatalf("lookups per client and domain = %v", perClient)
	}
	if generated != 22 || len(tunnelSubs) != 36 || len(wwwTokens) != 1 {
		t.Fatalf("generated %d, distinct tunnel subdomains %d, distinct www tokens %d", generated, len(tunnelSubs), len(wwwTokens))
	}
	want, _ := l7redact.ComputeDNSFeatures("www.example.lab.", key)
	for token := range wwwTokens {
		if token != string(want.NameToken) {
			t.Fatal("BIND's question name reduced to a different token than the name itself")
		}
	}
	if printed := fmt.Sprintf("%+v", lookups); strings.Contains(printed, "xq13k7vz0my5wt3hjb3fp8c") || strings.Contains(printed, "bbbbbbbb") || strings.Contains(printed, "www") {
		t.Fatal("a raw label of BIND's capture survived the reduction")
	}
	c := NewLookupCollector(DefaultLiveGrace)
	for _, l := range lookups {
		c.Observe(l, l.At)
	}
	minutes := c.Close(lookups[len(lookups)-1].At.Add(2 * 60e9))
	if len(minutes) != 1 || len(minutes[0].Lookups) != 98 || minutes[0].Dropped != 0 {
		t.Fatalf("published minutes = %d", len(minutes))
	}
}
