// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/publicdata"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

type directoryAnswers struct{ asked []string }

func (d *directoryAnswers) Do(r *http.Request) (*http.Response, error) {
	d.asked = append(d.asked, r.URL.RawQuery)
	body := `{"data":[{"asn":64500,"ix_id":1,"name":"Alpha-IX"},{"asn":64500,"ix_id":2,"name":"Beta-IX"},{"asn":65550,"ix_id":2,"name":"Beta-IX"}]}`
	if strings.HasSuffix(r.URL.Path, "/net") {
		body = `{"data":[{"asn":64500,"name":"Video Net","policy_general":"Open"},{"asn":65550,"name":"Us","policy_general":"Selective"}]}`
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestTheNetworksWorthPeeringWith(t *testing.T) {
	const tenant, other = "00000000-0000-0000-0000-0000000000a1", "00000000-0000-0000-0000-0000000000b1"
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	board := publicdata.NewBoard(nil, nil, log)
	directory := &directoryAnswers{}
	s := New(&config.Config{}, log, nil, nil, nil, nil).WithPublicData(board)
	s.peeringDirectory = opendata.NewPeeringDirectory(directory)
	now := time.Now()
	flows := func(tenant string, source, destination uint32, bytes uint64) flowstore.Row {
		return flowstore.Row{TenantID: tenant, TS: now.Add(-time.Minute), SrcASN: source, DstASN: destination, BytesScaled: bytes}
	}
	before := flows(tenant, 64500, 65550, 1<<40) // older than the hour below, so all of it was measured
	before.TS = now.Add(-2 * time.Hour)
	if err := s.flowStore.Insert(t.Context(), []flowstore.Row{
		before,
		flows(tenant, 64500, 65550, 9000), flows(tenant, 65550, 64500, 1000), // a video service, mostly toward us
		flows(tenant, 65550, 64501, 4000), // a backup service
		flows(tenant, 65550, 64512, 8000), // a private number is nobody on the internet
		flows(tenant, 0, 65550, 8000),     // a router that names no network
		flows(other, 64666, 65550, 1<<40), // someone else's traffic
	}); err != nil {
		t.Fatal(err)
	}
	get := func(query string) peeringCandidateList {
		t.Helper()
		w, r := httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v1/flows/peering-candidates?window=1h&"+query, nil)
		ctx := auth.WithPrincipal(tenancy.WithTenant(r.Context(), tenant), &auth.Principal{TenantID: tenant})
		if err := s.handlePeeringCandidates(w, r.WithContext(ctx)); err != nil {
			t.Fatal(err)
		}
		var out peeringCandidateList
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	got := get("own_asn=AS65550")
	if len(got.Items) != 2 || got.Items[0].ASN != 64500 || got.Items[0].BytesIn != 9000 || got.Items[0].BytesOut != 1000 || got.Items[1].ASN != 64501 {
		t.Fatalf("candidates = %+v, want the two networks beyond our own, most traffic first", got.Items)
	}
	if rate := got.Items[0].BitsPerSecond; rate != 10000.0*8/3600 {
		t.Errorf("the average rate is %f", rate)
	}
	if got.DirectoryOn || len(directory.asked) != 0 {
		t.Fatalf("PeeringDB was asked %v before anyone turned it on", directory.asked)
	}

	board.Switch(publicdata.Networks).Set(true)
	got = get("own_asn=65550")
	video := got.Items[0]
	if video.Name != "Video Net" || video.Policy != "Open" || video.Exchanges != 2 || len(video.Shared) != 1 || video.Shared[0].Name != "Beta-IX" || got.OwnName != "Us" {
		t.Errorf("the best candidate is %+v, want where both networks meet", video)
	}
	if len(directory.asked) != 2 || !strings.HasSuffix(directory.asked[0], "asn__in=64500,64501,65550") {
		t.Errorf("PeeringDB was asked %v, want the networks on the page and our own", directory.asked)
	}
	if got := get("limit=1"); len(got.Items) != 1 || got.Items[0].ASN != 65550 {
		t.Errorf("without our own number, our network leads the list: %+v", got.Items)
	}

	// A server with its own table of networks may not ask anyone (air gap).
	s.WithPublicData(publicdata.NewBoard(map[publicdata.Source]bool{publicdata.Networks: true}, nil, log))
	if got := get(""); got.DirectoryOn {
		t.Error("a local table of networks turned an outside directory on")
	}
}

func TestPublicNetworkNumbers(t *testing.T) {
	for asn, public := range map[uint32]bool{0: false, 1: true, 23456: false, 64496: true, 64511: true, 64512: false, 65534: false, 65535: false, 65536: true, 4199999999: true, 4200000000: false, 4294967295: false} {
		if publicASN(asn) != public {
			t.Errorf("AS%d: public = %t, want %t", asn, !public, public)
		}
	}
}
