// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flow

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// QualityEmitter is the optional production extension implemented by the bus
// emitter. Keeping it optional preserves small in-memory record emitters.
type QualityEmitter interface {
	EmitQuality(context.Context, []QualityReceipt) error
}

type qualityKey struct {
	exporter string
	protocol string
}

type qualityWindow struct {
	windowStartedAt   time.Time
	lastPacketAt      time.Time
	lastValidRecordAt time.Time

	packetsReceived     uint64
	recordsDecoded      uint64
	decodeErrorPackets  uint64
	templateMisses      uint64
	queueDroppedRecords uint64
	emitDroppedRecords  uint64

	templateState string
	samplingState string
	sawSampled    bool
	sawUnsampled  bool
}

func qualityProtocol(listener string, pkt []byte) string {
	switch listener {
	case "ipfix":
		return ProtoIPFIX
	case "sflow":
		return ProtoSFlow5
	case "netflow":
		if len(pkt) >= 2 {
			switch binary.BigEndian.Uint16(pkt[:2]) {
			case 5:
				return ProtoNetFlow5
			case 9:
				return ProtoNetFlow9
			}
		}
		return "netflow"
	default:
		return "netflow"
	}
}

func templateStateForProtocol(protocol string) string {
	switch protocol {
	case ProtoNetFlow5, ProtoSFlow5:
		return QualityTemplateNotApplicable
	case ProtoNetFlow9, ProtoIPFIX:
		return QualityTemplateLearning
	default:
		return QualityTemplateUnknown
	}
}

func saturatingQualityAdd(current, delta uint64) uint64 {
	if current >= MaxQualityCounter || delta > MaxQualityCounter-current {
		return MaxQualityCounter
	}
	return current + delta
}

func (c *Collector) observeQualityPacket(
	exporter, protocol string,
	at time.Time,
	recs []Record,
	templateMisses int,
	decodeFailed bool,
) qualityKey {
	key := qualityKey{exporter: exporter, protocol: protocol}
	c.qualityMu.Lock()
	defer c.qualityMu.Unlock()
	row := c.quality[key]
	if row == nil {
		if len(c.quality) >= MaxQualityReceiptsPerAgent {
			var oldestKey qualityKey
			var oldestAt time.Time
			first := true
			for candidate, receipt := range c.quality {
				if first || receipt.lastPacketAt.Before(oldestAt) {
					oldestKey, oldestAt, first = candidate, receipt.lastPacketAt, false
				}
			}
			if !first {
				delete(c.quality, oldestKey)
				// A queued stale snapshot can lose a later recovery packet to
				// this bounded table. Mark the loss for the optional fault worker.
				c.qualityEvictedAt = at
			}
		}
		row = &qualityWindow{
			windowStartedAt: at,
			templateState:   templateStateForProtocol(protocol),
			samplingState:   QualitySamplingUnknown,
		}
		c.quality[key] = row
	}
	row.lastPacketAt = at
	row.packetsReceived = saturatingQualityAdd(row.packetsReceived, 1)
	row.recordsDecoded = saturatingQualityAdd(row.recordsDecoded, uint64(len(recs)))
	if decodeFailed {
		row.decodeErrorPackets = saturatingQualityAdd(row.decodeErrorPackets, 1)
	}
	if templateMisses > 0 {
		row.templateMisses = saturatingQualityAdd(row.templateMisses, uint64(templateMisses))
		row.templateState = QualityTemplateMissing
	} else if len(recs) > 0 && (protocol == ProtoNetFlow9 || protocol == ProtoIPFIX) {
		row.templateState = QualityTemplateReady
	}
	if len(recs) > 0 {
		row.lastValidRecordAt = at
		for _, record := range recs {
			if record.SamplingRate > 1 {
				row.sawSampled = true
			} else {
				row.sawUnsampled = true
			}
		}
		switch {
		case row.sawSampled && row.sawUnsampled:
			row.samplingState = QualitySamplingMixed
		case row.sawSampled:
			row.samplingState = QualitySamplingSampled
		default:
			row.samplingState = QualitySamplingUnsampled
		}
	}
	return key
}

// observeRefusedSender remembers who was turned away, so the operator can see
// which address to allow. The table is small and cleared at every report: a
// flood of made-up addresses costs nothing and hides nothing for long.
func (c *Collector) observeRefusedSender(exporter, listener string, at time.Time) {
	key := qualityKey{exporter: exporter, protocol: qualityProtocol(listener, nil)}
	c.qualityMu.Lock()
	defer c.qualityMu.Unlock()
	row := c.refused[key]
	if row == nil {
		if len(c.refused) >= MaxRefusedSendersPerWindow {
			return
		}
		row = &qualityWindow{
			windowStartedAt: at,
			templateState:   templateStateForProtocol(key.protocol),
			samplingState:   QualitySamplingUnknown,
		}
		c.refused[key] = row
	}
	row.lastPacketAt = at
	row.packetsReceived = saturatingQualityAdd(row.packetsReceived, 1)
}

func (c *Collector) drainRefusedSenders(at time.Time) []QualityReceipt {
	c.qualityMu.Lock()
	defer c.qualityMu.Unlock()
	out := make([]QualityReceipt, 0, len(c.refused))
	for key, row := range c.refused {
		receipt := receiptFromQualityWindow(c, key, row, at)
		receipt.State = QualityStateRefused
		out = append(out, EvaluateQualityState(receipt, at))
	}
	clear(c.refused)
	sort.Slice(out, func(i, j int) bool { return qualityReceiptKey(out[i]) < qualityReceiptKey(out[j]) })
	return out
}

// reportRefusedSenders names the senders this collector turned away since the
// last report: to the console in a batch of their own, which a control plane
// from before this state drops without touching the exporters' receipts, and
// in the local log when the set changes.
func (c *Collector) reportRefusedSenders(ctx context.Context, emitter QualityEmitter, at time.Time) {
	refused := c.drainRefusedSenders(at)
	valid := refused[:0]
	names := make([]string, 0, len(refused))
	for _, receipt := range refused {
		normalized, err := ValidateQualityReceipt(receipt)
		if err != nil {
			c.stats.QualityInvalidReceipts.Add(1)
			continue
		}
		valid = append(valid, normalized)
		names = append(names, normalized.ExporterAddress+" ("+normalized.Protocol+")")
	}
	if len(valid) == 0 {
		c.refusedLogged = ""
		return
	}
	if set := strings.Join(names, ", "); set != c.refusedLogged {
		c.refusedLogged = set
		how := "add its address to that listener's allowed_sources"
		if c.cfg.Senders.Enabled() {
			how = "add it in the console under Planes, Flow, or to that listener's allowed_sources"
		}
		c.log.Warn("flow: refused senders that nobody allowed; to accept one, "+how, "senders", names)
	}
	if err := emitter.EmitQuality(ctx, valid); err != nil {
		c.stats.QualityEmitErrors.Add(1)
		c.log.Error("flow: refused-sender report failed", "senders", len(valid), "error", err.Error())
	}
}

func (c *Collector) observeQualityQueueDrop(key qualityKey) {
	c.qualityMu.Lock()
	defer c.qualityMu.Unlock()
	if row := c.quality[key]; row != nil {
		row.queueDroppedRecords = saturatingQualityAdd(row.queueDroppedRecords, 1)
	}
}

func (c *Collector) observeQualityEmitDrops(batch []Record) {
	counts := map[qualityKey]uint64{}
	for _, record := range batch {
		counts[qualityKey{exporter: record.Exporter, protocol: record.Protocol}]++
	}
	c.qualityMu.Lock()
	defer c.qualityMu.Unlock()
	for key, count := range counts {
		if row := c.quality[key]; row != nil {
			row.emitDroppedRecords = saturatingQualityAdd(row.emitDroppedRecords, count)
		}
	}
}

func receiptFromQualityWindow(c *Collector, key qualityKey, row *qualityWindow, at time.Time) QualityReceipt {
	receipt := QualityReceipt{
		TenantID: c.cfg.TenantID, AgentID: c.cfg.AgentID,
		ExporterAddress: key.exporter, Protocol: key.protocol,
		WindowStartedAt: row.windowStartedAt, WindowEndedAt: at, LastPacketAt: row.lastPacketAt,
		PacketsReceived: row.packetsReceived, RecordsDecoded: row.recordsDecoded,
		DecodeErrorPackets: row.decodeErrorPackets, TemplateMisses: row.templateMisses,
		QueueDroppedRecords: row.queueDroppedRecords, EmitDroppedRecords: row.emitDroppedRecords,
		TemplateState: row.templateState, SamplingState: row.samplingState,
	}
	if !row.lastValidRecordAt.IsZero() {
		last := row.lastValidRecordAt
		receipt.LastValidRecordAt = &last
	}
	return EvaluateQualityState(receipt, at)
}

// qualitySnapshot returns a stable, bounded copy without resetting the active
// observation windows. It exists for diagnostics and focused tests.
func (c *Collector) qualitySnapshot(at time.Time) []QualityReceipt {
	c.qualityMu.Lock()
	defer c.qualityMu.Unlock()
	out := make([]QualityReceipt, 0, len(c.quality))
	for key, row := range c.quality {
		out = append(out, receiptFromQualityWindow(c, key, row, at.UTC()))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ExporterAddress != out[j].ExporterAddress {
			return out[i].ExporterAddress < out[j].ExporterAddress
		}
		return out[i].Protocol < out[j].Protocol
	})
	return out
}

func (c *Collector) drainQuality(at time.Time) []QualityReceipt {
	c.qualityMu.Lock()
	defer c.qualityMu.Unlock()
	out := make([]QualityReceipt, 0, len(c.quality))
	for key, row := range c.quality {
		out = append(out, receiptFromQualityWindow(c, key, row, at))
		row.windowStartedAt = at
		row.packetsReceived = 0
		row.recordsDecoded = 0
		row.decodeErrorPackets = 0
		row.templateMisses = 0
		row.queueDroppedRecords = 0
		row.emitDroppedRecords = 0
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ExporterAddress != out[j].ExporterAddress {
			return out[i].ExporterAddress < out[j].ExporterAddress
		}
		return out[i].Protocol < out[j].Protocol
	})
	return out
}

func (c *Collector) restoreQuality(receipts []QualityReceipt) {
	c.qualityMu.Lock()
	defer c.qualityMu.Unlock()
	for _, receipt := range receipts {
		key := qualityKey{exporter: receipt.ExporterAddress, protocol: receipt.Protocol}
		row := c.quality[key]
		if row == nil {
			continue
		}
		if receipt.WindowStartedAt.Before(row.windowStartedAt) {
			row.windowStartedAt = receipt.WindowStartedAt
		}
		row.packetsReceived = saturatingQualityAdd(row.packetsReceived, receipt.PacketsReceived)
		row.recordsDecoded = saturatingQualityAdd(row.recordsDecoded, receipt.RecordsDecoded)
		row.decodeErrorPackets = saturatingQualityAdd(row.decodeErrorPackets, receipt.DecodeErrorPackets)
		row.templateMisses = saturatingQualityAdd(row.templateMisses, receipt.TemplateMisses)
		row.queueDroppedRecords = saturatingQualityAdd(row.queueDroppedRecords, receipt.QueueDroppedRecords)
		row.emitDroppedRecords = saturatingQualityAdd(row.emitDroppedRecords, receipt.EmitDroppedRecords)
	}
}

func (c *Collector) emitQualityReceipts(ctx context.Context, at time.Time) {
	emitter, ok := c.emit.(QualityEmitter)
	if !ok {
		return
	}
	c.reportRefusedSenders(ctx, emitter, at)
	receipts := c.drainQuality(at)
	if len(receipts) == 0 {
		return
	}
	// RTP-12: untrusted flow ingest must never be able to wedge quality
	// reporting. A single malformed/unrepresentable window (e.g. a hostile
	// datagram accounted as a template miss on a protocol that has no templates)
	// would otherwise fail the whole batch at the emit edge, and because the
	// window state survives a failed emit it would re-fail forever — stranding
	// every healthy exporter in the batch as "stale". Fail open on the parse:
	// drop the bad window, count it, and keep emitting the rest so healthy
	// exporters stay fresh (docs/guardrails.md G12-N, CONTRIBUTING.md).
	valid := receipts[:0]
	var invalid int
	invalidExporters := make(map[string]struct{})
	for _, receipt := range receipts {
		normalized, err := ValidateQualityReceipt(receipt)
		if err != nil {
			invalid++
			exporter := receipt.ExporterAddress
			if addr, parseErr := netip.ParseAddr(exporter); parseErr == nil {
				exporter = addr.Unmap().String()
			}
			invalidExporters[exporter] = struct{}{}
			continue
		}
		valid = append(valid, normalized)
	}
	if invalid > 0 {
		c.stats.QualityInvalidReceipts.Add(uint64(invalid))
		c.log.Warn("flow: dropped unrepresentable quality receipt(s); ingest cannot wedge reporting",
			"dropped", invalid, "emitting", len(valid))
	}
	if len(valid) == 0 {
		return
	}
	if _, ok := c.evidence.(FaultEmitter); ok && c.faultQueue != nil {
		configuredReceipts := make([]QualityReceipt, 0, len(valid))
		for _, receipt := range valid {
			// A dropped protocol window leaves the exporter state unknown.
			// One stale valid window must not become a false silence fault
			// when another observed protocol was invalid this tick.
			if _, incomplete := invalidExporters[receipt.ExporterAddress]; incomplete {
				continue
			}
			if _, configured := c.evidenceSources[receipt.ExporterAddress]; configured {
				configuredReceipts = append(configuredReceipts, receipt)
			}
		}
		if len(configuredReceipts) != 0 {
			select {
			case c.faultQueue <- configuredReceipts:
			default:
				c.stats.EvidenceQueueDrops.Add(1)
				if counter, ok := c.evidence.(interface{ QueueDrop() }); ok {
					counter.QueueDrop()
				}
			}
		}
	}
	if err := emitter.EmitQuality(ctx, valid); err != nil {
		c.restoreQuality(valid)
		c.stats.QualityEmitErrors.Add(1)
		c.log.Error("flow: quality receipt emit failed",
			"receipts", len(valid), "error", err.Error())
		return
	}
	c.stats.QualityReceipts.Add(uint64(len(valid)))
}
