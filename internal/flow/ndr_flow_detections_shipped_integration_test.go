// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package flow_test

import (
	"encoding/json"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
	"github.com/ctlplne/probectl/internal/threat"
)

// ndrRecord is one synthetic flow report: it describes an observation and
// sends no traffic to the addresses it names.
type ndrRecord struct {
	src, dst         [4]byte
	srcPort, dstPort uint16
	at               time.Time
	bytes            uint64
}

func ndrRecords(t *testing.T, records []ndrRecord) []byte {
	t.Helper()
	const templateID = uint16(348)
	fields := [...]uint16{8, 4, 12, 4, 7, 2, 11, 2, 4, 1, 6, 1, 1, 8, 2, 8, 34, 4, 152, 8, 153, 8}
	exported := time.Now().Unix()
	if exported < 0 || exported > math.MaxUint32 {
		t.Fatal("fixture clocks are outside the export fields")
	}
	template := nativeWire(t, templateID, uint16(len(fields)/2), fields)
	var body []byte
	for _, r := range records {
		start, end := r.at.Add(-500*time.Millisecond).UnixMilli(), r.at.UnixMilli()
		body = append(body, nativeWire(t, r.src, r.dst, r.srcPort, r.dstPort, uint8(6), uint8(16),
			r.bytes, uint64(1), uint32(1), uint64(start), uint64(end))...)
	}
	size := 24 + len(template) + len(body)
	if size > math.MaxUint16 {
		t.Fatal("fixture report exceeds an IPFIX envelope")
	}
	head := nativeWire(t, uint16(10), uint16(size), uint32(exported), uint32(0), uint32(44),
		uint16(2), uint16(4+len(template)), template)
	return append(head, nativeWire(t, templateID, uint16(4+len(body)), body)...)
}

// TestShippedNDRFlowDetectionsStayInTheirTenant (FX-48, F37): the
// shipped collector, bus and control plane raise the beaconing, lateral
// fan-out and egress-to-known-bad detections from flow reports, each with its
// own evidence and incident, in the tenant whose agent reported them. The
// egress match comes from a threat-intel feed served from a local mirror. The
// sibling's reports, irregular callbacks, a fan-out below the threshold and
// no flow to the listed address, raise nothing, and it cannot read the other
// tenant's incidents.
func TestShippedNDRFlowDetectionsStayInTheirTenant(t *testing.T) {
	const listed = "198.51.100.70"
	mirror := t.TempDir()
	if err := os.WriteFile(filepath.Join(mirror, "feodo_tracker"), []byte(listed+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stack := shipped.Start(t, shipped.Options{Name: "ndr-beacon-lateral", TenantBand: 4, Env: map[string]string{
		"PROBECTL_THREATINTEL_ENABLED": "true", "PROBECTL_THREATINTEL_FEEDS": "feodo_tracker",
		"PROBECTL_THREATINTEL_REFRESH": "5s", "PROBECTL_THREATINTEL_MIRROR": mirror,
	}})
	operator := stack.OnboardOperator(t, "root@msp-ndr-patterns.example")
	run := "ndr-pat-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	lanes := []*nativeLane{{name: "red", octet: 183}, {name: "blue", octet: 183}}
	for _, lane := range lanes {
		lane.provision(t, stack, operator, run)
	}
	shipped.Await(t, "the mirrored threat-intel feed loaded", 30*time.Second, func() bool {
		code, raw := stack.Do(t, lanes[0].cookie, http.MethodGet, "/v1/threat/intel/status", nil)
		var status struct {
			IOCCount int `json:"ioc_count"`
		}
		return code == http.StatusOK && json.Unmarshal(raw, &status) == nil && status.IOCCount == 1
	})
	first := time.Now().UTC().Truncate(time.Second).Add(-4 * time.Minute)
	beaconSrc, fanSrc, c2 := [4]byte{10, 183, 30, 3}, [4]byte{10, 183, 30, 4}, [4]byte{198, 51, 100, 60}
	jitter := []time.Duration{0, 6, 31, 33, 70, 74, 120, 129, 160, 199}
	for i, lane := range lanes {
		var records []ndrRecord
		for n := range 10 {
			at := first.Add(time.Duration(20*n) * time.Second) // a 20-second metronome
			if i == 1 {
				at = first.Add(jitter[n] * time.Second) // irregular callbacks
			}
			// Each call is a connection of its own. One that stays open is no beacon, however often a router tells of it.
			records = append(records, ndrRecord{src: beaconSrc, dst: c2, srcPort: uint16(42001 + n), dstPort: 443, at: at, bytes: 900})
		}
		fan := 10
		if i == 1 {
			fan = 5 // below the default fan-out of 10
		}
		for n := range fan {
			records = append(records, ndrRecord{src: fanSrc, dst: [4]byte{10, 183, 40, byte(n + 1)}, srcPort: uint16(50000 + n),
				dstPort: 22, at: first.Add(time.Duration(200+n) * time.Second), bytes: 4000})
		}
		if i == 0 {
			records = append(records, ndrRecord{src: [4]byte{10, 183, 30, 5}, dst: [4]byte{198, 51, 100, 70}, srcPort: 51515,
				dstPort: 8443, at: first.Add(215 * time.Second), bytes: 1200})
		}
		conn, err := net.DialTimeout("udp", lane.listeners["IPFIX"], 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		frame := ndrRecords(t, records)
		if n, err := conn.Write(frame); err != nil || n != len(frame) {
			t.Fatal("write the tenant's ordered synthetic flow reports", lane.name, n, err)
		}
		_ = conn.Close()
	}

	var red ndrDetections
	shipped.Await(t, "the three detections reached the incident store", 45*time.Second, func() bool {
		red = readNDRDetections(t, stack, lanes[0])
		return len(red.Items) >= 3
	})
	byKind := map[string]threat.Detection{}
	for _, item := range red.Items {
		byKind[item.Kind] = item
	}
	beacon, lateral, intel := byKind["ndr.beaconing"], byKind["ndr.lateral"], byKind["ndr.egress_intel"]
	if len(red.Items) != 3 || beacon.Source != "ndr-beaconing-default" || beacon.Confidence != 65 || beacon.IncidentID == "" ||
		lateral.Source != "ndr-lateral-default" || lateral.Entity != "10.183.30.4" || lateral.Confidence != 60 || lateral.IncidentID == "" ||
		intel.Source != "ndr-egress-intel-default" || intel.Confidence != 90 || intel.IncidentID == "" {
		t.Fatalf("the reporting tenant's detections = %+v", red.Items)
	}
	want := map[string]map[string]string{
		beacon.IncidentID:  {"beacon.interval_s": "20.0", "beacon.jitter": "0.000", "beacon.samples": "8", "beacon.scope": "external"},
		lateral.IncidentID: {"lateral.fanout": "10"},
		intel.IncidentID:   {"intel.source": "feodo_tracker"},
	}
	for id, attributes := range want {
		var detail incident.Incident
		lanes[0].do(t, stack, http.MethodGet, "/v1/incidents/"+id, nil, &detail, http.StatusOK)
		if detail.TenantID != lanes[0].id || len(detail.Signals) != 1 {
			t.Fatalf("incident %s is not one tenant-owned signal: %+v", id, detail)
		}
		for key, value := range attributes {
			if detail.Signals[0].Attributes[key] != value {
				t.Fatalf("incident %s evidence %s = %q, want %q (%v)", id, key, detail.Signals[0].Attributes[key], value, detail.Signals[0].Attributes)
			}
		}
		lanes[1].do(t, stack, http.MethodGet, "/v1/incidents/"+id, nil, nil, http.StatusNotFound)
	}
	// The sibling's reports reached its store, so silence is a verdict, not a
	// missing input.
	plan := nativeGoldenPlan(lanes[1].octet, first.Add(4*time.Minute), []string{"src_addr"})
	plan.DataSeries, plan.From, plan.To = "raw", first.Add(-time.Second), first.Add(5*time.Minute)
	shipped.Await(t, "the sibling's reports reached raw ClickHouse", 40*time.Second, func() bool {
		return lanes[1].query(t, stack, plan).Totals["flows:total"] == "15"
	})
	if blue := readNDRDetections(t, stack, lanes[1]); len(blue.Items) != 0 {
		t.Fatalf("irregular callbacks or a small fan-out raised detections: %+v", blue.Items)
	}
}
