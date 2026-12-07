// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flow

import (
	"context"
	"math"
	"testing"
	"time"
)

func TestDecoderRejectsOverflowedCounters(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields []ipfixField
		row    []byte
		reject bool
	}{
		{"sum", []ipfixField{{ID: ieInBytes, Len: 8}, {ID: ieOutBytes, Len: 8}},
			(&wireBuf{}).u64(math.MaxUint64).u64(1).b, true},
		{"mixed datagram stays atomic", []ipfixField{{ID: ieInBytes, Len: 8}, {ID: ieOutBytes, Len: 8}},
			(&wireBuf{}).u64(12).u64(13).u64(math.MaxUint64).u64(1).b, true},
		{"sampled bytes", []ipfixField{{ID: ieInBytes, Len: 8}, {ID: ieSamplingIvl, Len: 8}},
			(&wireBuf{}).u64(math.MaxUint64/2 + 1).u64(2).b, true},
		{"sampled packets", []ipfixField{{ID: ieInPackets, Len: 8}, {ID: ieSamplingIvl, Len: 8}},
			(&wireBuf{}).u64(math.MaxUint64/2 + 1).u64(2).b, true},
		{"largest safe product", []ipfixField{{ID: ieInBytes, Len: 8}, {ID: ieSamplingIvl, Len: 8}},
			(&wireBuf{}).u64(math.MaxUint64 / 2).u64(2).b, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := NewDecoder(time.Hour, 8)
			packet := ipfixMsg(uint32(testTime.Unix()), 9,
				ipfixTemplateSet(2, 300, 0, tc.fields), ipfixDataSet(300, tc.row))
			recs, _, err := d.Decode(packet, exporter, testTime)
			if tc.reject {
				if err == nil || len(recs) != 0 {
					t.Fatalf("overflow accepted: records=%d err=%v", len(recs), err)
				}
				return
			}
			if err != nil || len(recs) != 1 || recs[0].ToProto().GetBytesScaled() != math.MaxUint64-1 {
				t.Fatalf("exact boundary refused: records=%d err=%v", len(recs), err)
			}
		})
	}
}

func TestBusEmitterRejectsCounterOverflowBeforePublish(t *testing.T) {
	for _, tc := range []struct {
		name string
		rec  Record
	}{
		{"bytes", Record{Bytes: math.MaxUint64/2 + 1, SamplingRate: 2}},
		{"packets", Record{Packets: math.MaxUint64/2 + 1, SamplingRate: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cb := &captureBus{}
			rec := tc.rec
			rec.TenantID, rec.AgentID = "tenant-a", "agent-a"
			if err := NewBusEmitter(cb, "tenant-a").Emit(context.Background(), []Record{rec}); err == nil || cb.n != 0 {
				t.Fatalf("overflow batch published: err=%v publishes=%d", err, cb.n)
			}
		})
	}
}
