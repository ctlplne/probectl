// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/big"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/anomaly"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

var (
	errDDoSTimingCoverage   = fmt.Errorf("%w: original reports do not independently support the short-window decision", anomaly.ErrDDoSCoverage)
	errDDoSExporterCoverage = fmt.Errorf("%w: a required exporter was unobserved", anomaly.ErrDDoSCoverage)
	errDDoSExporterSampling = fmt.Errorf("%w: the observed exporter and sampling rate sets differ", anomaly.ErrDDoSCoverage)
	errDDoSSampleCoverage   = fmt.Errorf("%w: a sampling group contains too few original flow records", anomaly.ErrDDoSCoverage)
	errDDoSTrendCoverage    = fmt.Errorf("%w: volume follows a weekly trend without independent corroboration", anomaly.ErrDDoSCoverage)
	errDDoSCounterIntegrity = fmt.Errorf("%w: corrected flow counters disagree with their original evidence", anomaly.ErrDDoSCoverage)
)

type ddosExporterRate struct {
	exporter, rate string
}

type ddosProjectedWindow struct {
	observation       anomaly.DDoSObservation
	evidence          flow.DDoSWindowEvidence
	samplingRates     map[ddosExporterRate]struct{}
	thinVectorPackets map[ddosTrafficVector]*big.Int
}

type ddosTrafficVector struct {
	class   anomaly.DDoSClass
	service string
}

type ddosSampledVector struct {
	sampling ddosExporterRate
	vector   ddosTrafficVector
}

type ddosVectorSupport struct {
	records int
	packets big.Int
}

func assessMatchedDDoS(ctx context.Context, capture *reportFlowCapture, settings ddosAssessmentSettings, match ddosMatchedWindow, work int64) (flow.DDoSAssessment, error) {
	assessment, err := assessCapturedDDoS(ctx, capture, settings, match.clocks, match.beforeIndex, match.afterIndex, work)
	if err == nil && match.volumeFollowsTrend && assessment.Detection != nil {
		// A growing destination count describes the same flow population as
		// the volume increase. It cannot corroborate a continuing trend.
		switch assessment.Detection.Class {
		case anomaly.DDoSVolumetric, anomaly.DDoSPrefixSpread:
			return flow.DDoSAssessment{}, errDDoSTrendCoverage
		}
	}
	return assessment, err
}

func assessCapturedDDoS(ctx context.Context, capture *reportFlowCapture, settings ddosAssessmentSettings, windows anomaly.FlowFieldComparisonClocks, beforeIndex, afterIndex int, work int64) (flow.DDoSAssessment, error) {
	var empty flow.DDoSAssessment
	tenant, ok := tenancy.FromContext(ctx)
	if !ok || capture == nil || tenant.String() != capture.TenantID {
		return empty, tenancy.ErrNoTenant
	}
	if capture.SourceGeneration < 1 || beforeIndex < 0 || afterIndex <= beforeIndex || afterIndex >= len(capture.Results) {
		return empty, anomaly.ErrDDoSCoverage
	}
	left, right := capture.Results[beforeIndex], capture.Results[afterIndex]
	if left.TenantID != capture.TenantID || right.TenantID != capture.TenantID {
		return empty, tenancy.ErrNoTenant
	}
	if left.Result.TagRevision != right.Result.TagRevision || !left.TagAsOf.Equal(right.TagAsOf) ||
		left.Result.RoleDigest != right.Result.RoleDigest || left.Result.RoutingProof != right.Result.RoutingProof ||
		!left.Result.Query.From.Equal(windows.Before.Start) || !left.Result.Query.To.Equal(windows.Before.End) ||
		!right.Result.Query.From.Equal(windows.After.Start) || !right.Result.Query.To.Equal(windows.After.End) {
		return empty, anomaly.ErrDDoSCoverage
	}
	scope, err := ddosCaptureScope(capture, settings, right)
	if err != nil {
		return empty, err
	}
	fixed := settings.Input.FixedLimit()
	before, err := projectDDoSWindow(ctx, left, settings, scope, work/4)
	if fixed && errors.Is(err, anomaly.ErrDDoSCoverage) {
		before, err = quietDDoSWindow(left, settings, scope), nil // it decides nothing
	}
	if err != nil {
		return empty, err
	}
	after, err := projectDDoSWindow(ctx, right, settings, scope, work/4)
	if fixed && err != nil && withoutDDoSTraffic(right) {
		after, err = quietDDoSWindow(right, settings, scope), nil
	}
	if err != nil {
		return empty, err
	}
	// Cited reads reconstruct an already admitted receipt at its original clocks.
	if !settings.Cited && !fixed && !maps.Equal(before.samplingRates, after.samplingRates) {
		return empty, errDDoSExporterSampling
	}
	reference, current := before.observation, after.observation
	compared := before
	if fixed {
		compared = quietDDoSWindow(left, settings, scope)
	}
	limits := settings.thresholds()
	finding, err := evaluateProjectedDDoS(ctx, compared, after, limits, work/2)
	if err != nil {
		return empty, err
	}
	if fixed && finding != nil {
		// The receipt still says what was measured a week before.
		finding.ReferenceBytes, finding.ReferencePackets = reference.Bytes, reference.Packets
	}
	finding, application, err := qualifyProjectedDDoS(ctx, reference, current, finding, settings.readApplication, limits, work/4)
	if err != nil {
		return empty, err
	}
	if err := checkDDoSTimingEvidence(ctx, right, settings, scope, before, finding, application, work/4); err != nil {
		return empty, err
	}
	return flow.DDoSAssessment{ViewID: settings.View.ID, Version: settings.View.Version, Prefix: settings.Target.String(),
		Direction: settings.Input.Direction, ReferenceMode: settings.Input.ReferenceMode, Before: before.evidence, After: after.evidence, Detection: finding, Application: application}, ctx.Err()
}

// withoutDDoSTraffic reports whether a window was read completely and holds no flow of the
// protected network.
func withoutDDoSTraffic(captured capturedReportFlow) bool {
	result := captured.Result
	return result.Source == "raw" && result.Coverage != nil && result.Coverage.CompleteInputs && len(result.Rows) == 0 && result.OldestInput.IsZero()
}

// quietDDoSWindow is a window as if no flow of the protected network had been recorded.
func quietDDoSWindow(captured capturedReportFlow, settings ddosAssessmentSettings, scope string) ddosProjectedWindow {
	result := captured.Result
	observed := anomaly.DDoSObservation{TenantID: captured.TenantID, Scope: scope, Target: settings.Target, Direction: settings.Input.Direction,
		From: result.Query.From, To: result.Query.To, Citation: ddosWindowCitation(captured, scope), Complete: true,
		Bytes: "0", Packets: "0", SYNOnlyPackets: "0", UDPPackets: "0"}
	return ddosProjectedWindow{observation: observed, evidence: flow.DDoSWindowEvidence{From: observed.From, To: observed.To, Source: "raw",
		ResolutionSeconds: max(result.ResolutionSeconds, 1), Bytes: observed.Bytes, Packets: observed.Packets, Citation: observed.Citation}}
}

func ddosWindowCitation(captured capturedReportFlow, scope string) string {
	return captured.ID + ":" + captured.Version + ":" + captured.Result.Query.To.UTC().Format(time.RFC3339Nano) + ":" + scope
}

func evaluateProjectedDDoS(ctx context.Context, reference, current ddosProjectedWindow, limits anomaly.DDoSThresholds, work int64) (*anomaly.DDoSDetection, error) {
	finding, err := anomaly.EvaluateDDoS(ctx, reference.observation, current.observation, limits, work)
	if err != nil || finding == nil {
		return finding, err
	}
	if len(current.thinVectorPackets) == 0 {
		return finding, nil
	}
	// Keep the full packet population and historical upper bound. Check that
	// the claimed vector still qualifies without thin current sampling groups.
	supported := current.observation
	var changed bool
	selected := ddosTrafficVector{finding.Class, finding.Service}
	if finding.Class == anomaly.DDoSReflection || finding.Class == anomaly.DDoSMixedVectors {
		supported.Reflection = slices.Clone(supported.Reflection)
	}
	for vector, thin := range current.thinVectorPackets {
		if selected != vector && finding.Class != anomaly.DDoSMixedVectors {
			continue
		}
		if vector.class == anomaly.DDoSSYN {
			var ok bool
			supported.SYNOnlyPackets, ok = ddosPacketsWithoutThinEvidence(supported.SYNOnlyPackets, thin)
			if !ok {
				return nil, anomaly.ErrDDoSCoverage
			}
			changed = true
			continue
		}
		for i := range supported.Reflection {
			entry := supported.Reflection[i]
			if entry.Service != vector.service {
				continue
			}
			packets, ok := ddosPacketsWithoutThinEvidence(entry.Packets, thin)
			if !ok {
				return nil, anomaly.ErrDDoSCoverage
			}
			supported.Reflection[i].Packets = packets
			changed = true
			break
		}
	}
	if !changed {
		return finding, nil
	}
	confirmed, err := anomaly.EvaluateDDoS(ctx, reference.observation, supported, limits, work)
	if err != nil {
		return nil, err
	}
	if confirmed == nil || confirmed.Class != finding.Class || confirmed.Service != finding.Service {
		return nil, errDDoSSampleCoverage
	}
	return finding, nil
}

func ddosPacketsWithoutThinEvidence(original string, thin *big.Int) (string, bool) {
	measured, ok := ddosWindowCounter(original)
	if !ok || measured.Cmp(thin) < 0 {
		return "", false
	}
	return measured.Sub(measured, thin).String(), true
}

func checkDDoSTimingEvidence(ctx context.Context, captured capturedReportFlow, settings ddosAssessmentSettings, scope string,
	reference ddosProjectedWindow, finding *anomaly.DDoSDetection, application *anomaly.DDoSApplicationEvidence, work int64) error {
	// Cited reads reconstruct the already admitted receipt. New detection
	// policy applies during prospective assessment and episode admission.
	if settings.Cited || !anomaly.DDoSFastPeriod(settings.Input.PeriodSeconds) ||
		!slices.ContainsFunc(captured.Result.Rows, func(row flowstore.PlanRow) bool { return row.CrossesWindowStart }) {
		return ctx.Err()
	}
	// Keep the reference's end-clock counters. The contained reports must
	// support the current decision, including quiet coverage after an episode.
	current, err := projectDDoSWindowRows(ctx, captured, settings, scope, work, true)
	if errors.Is(err, anomaly.ErrDDoSCoverage) {
		return errDDoSTimingCoverage
	}
	if err != nil {
		return err
	}
	if current.observation.ObservedRecords < settings.Input.MinObservedRecords ||
		!maps.Equal(reference.samplingRates, current.samplingRates) {
		return errDDoSTimingCoverage
	}
	limits := settings.thresholds()
	confirmed, err := evaluateProjectedDDoS(ctx, reference, current, limits, work)
	if errors.Is(err, anomaly.ErrDDoSRecordSupport) || errors.Is(err, errDDoSSampleCoverage) {
		return errDDoSTimingCoverage
	}
	if err != nil {
		return err
	}
	if confirmed != nil && application != nil {
		var timedApplication *anomaly.DDoSApplicationEvidence
		confirmed, timedApplication, err = anomaly.QualifyDDoSApplication(ctx, reference.observation, current.observation, application.Reference, application.Current, confirmed, limits, work)
		if err != nil {
			return err
		}
		if timedApplication == nil || timedApplication.State != application.State {
			return errDDoSTimingCoverage
		}
	}
	// Removing reports can expose a vector that crossing traffic diluted
	// below its share threshold. A disagreement cannot establish recovery.
	if finding == nil && confirmed == nil {
		return ctx.Err()
	}
	if finding == nil || confirmed == nil || confirmed.Class != finding.Class || confirmed.Service != finding.Service {
		return errDDoSTimingCoverage
	}
	return ctx.Err()
}

func ddosCaptureScope(capture *reportFlowCapture, settings ddosAssessmentSettings, result capturedReportFlow) (string, error) {
	authority, err := flowEvidenceAuthorityDigest(capture, settings.View, result)
	if err != nil {
		return "", err
	}
	// Include the selected exporter set in scoped citations. Keep citations
	// for existing rules stable when no exporter set was configured.
	material := authority + "\x00" + settings.Target.String() + "\x00" + settings.Input.Direction
	if len(settings.Input.RequiredExporters) != 0 {
		material += "\x00" + strings.Join(settings.Input.RequiredExporters, "\x00")
	}
	digest := crypto.Hash([]byte(material))
	if len(digest) != 32 {
		return "", anomaly.ErrDDoSCoverage
	}
	return hex.EncodeToString(digest), nil
}

func projectDDoSWindow(ctx context.Context, captured capturedReportFlow, settings ddosAssessmentSettings, scope string, memory int64) (ddosProjectedWindow, error) {
	projected, err := projectDDoSWindowRows(ctx, captured, settings, scope, memory, false)
	if err != nil {
		return ddosProjectedWindow{}, err
	}
	// Fast comparisons need evidence for both pressure and recovery. A thin
	// reference can exaggerate growth, and a thin current window can look quiet.
	if !settings.Cited && anomaly.DDoSFastPeriod(settings.Input.PeriodSeconds) && projected.observation.ObservedRecords < settings.Input.MinObservedRecords {
		return ddosProjectedWindow{}, anomaly.ErrDDoSRecordSupport
	}
	return projected, nil
}

func projectDDoSWindowRows(ctx context.Context, captured capturedReportFlow, settings ddosAssessmentSettings, scope string, memory int64,
	excludeCrossing bool) (ddosProjectedWindow, error) {
	var empty ddosProjectedWindow
	result := captured.Result
	if captured.ID != settings.View.ID || captured.Version != settings.View.Version || scope == "" ||
		result.Source != "raw" || result.Coverage == nil || !result.Coverage.CompleteInputs || result.OldestInput.IsZero() ||
		result.Query.View != "table" || result.DetailLimited || result.Other != nil || result.ResolutionSeconds < 1 || result.ResolutionSeconds > settings.Input.PeriodSeconds ||
		len(result.Rows) == 0 || int64(len(result.Rows)) > memory/512 {
		return empty, anomaly.ErrDDoSCoverage
	}
	totals := ddosWindowTotals{addresses: make(map[netip.Addr]bool), services: make(map[string]*big.Int)}
	if !settings.Cited && anomaly.DDoSFastPeriod(settings.Input.PeriodSeconds) {
		totals.sampledVectors = make(map[ddosSampledVector]*ddosVectorSupport)
	}
	required := settings.Input.RequiredExporters
	observedExporters := make(map[string]bool, len(required))
	groupSampledExporters := settings.groupSampledExporters()
	var samplingRates map[ddosExporterRate]struct{}
	if len(required) != 0 || groupSampledExporters {
		samplingRates = make(map[ddosExporterRate]struct{}, len(required))
	}
	for _, row := range result.Rows {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		if !settings.Cited && row.InvalidSamplingCounters {
			return empty, errDDoSCounterIntegrity
		}
		if excludeCrossing && row.CrossesWindowStart {
			continue
		}
		var exporter string
		if len(required) != 0 {
			exporter = row.Group["exporter"]
			if !slices.Contains(required, exporter) {
				return empty, errDDoSExporterCoverage
			}
			observedExporters[exporter] = true
		} else if groupSampledExporters {
			exporter = row.Group["exporter"]
		}
		if err := totals.add(settings, row, exporter); err != nil {
			return empty, err
		}
		if samplingRates != nil {
			addDDoSExporterRates(samplingRates, exporter, row)
		}
	}
	if len(observedExporters) != len(required) {
		return empty, errDDoSExporterCoverage
	}
	// The minimum follows the same exporter and rate boundaries used to
	// compare observations. An adequately sampled edge cannot support another.
	for _, records := range totals.sampledRecords {
		if records < settings.Input.MinObservedRecords {
			return empty, errDDoSSampleCoverage
		}
	}
	observed := anomaly.DDoSObservation{TenantID: captured.TenantID, Scope: scope, Target: settings.Target, Direction: settings.Input.Direction,
		From: result.Query.From, To: result.Query.To, Citation: ddosWindowCitation(captured, scope), Complete: true,
		Bytes: totals.bytes.String(), Packets: totals.packets.String(), SYNOnlyPackets: totals.syn.String(), UDPPackets: totals.udp.String(),
		UnclassifiedTCPPackets: totals.unclassifiedTCP.String(), UnclassifiedUDPPackets: totals.unclassifiedUDP.String(),
		ObservedRecords: totals.records, ObservedAddresses: len(totals.addresses)}
	if !settings.Cited || settings.TransportCoverage {
		observed.UnclassifiedTransportPackets = totals.unclassifiedTransport.String()
	}
	if settings.Input.Application != nil {
		observed.ApplicationBytes, observed.ApplicationPackets = totals.applicationBytes.String(), totals.applicationPackets.String()
		// Prospective admission needs socket coverage. Cited reads reconstruct
		// the original receipt from its stored detector counters.
		if !settings.Cited {
			observed.UnknownApplicationBytes = totals.unknownApplicationBytes.String()
			observed.UnknownApplicationPackets = totals.unknownApplicationPackets.String()
		}
	}
	for service, packets := range totals.services {
		observed.Reflection = append(observed.Reflection, anomaly.ReflectionObservation{Service: service, Packets: packets.String()})
	}
	evidence := flow.DDoSWindowEvidence{From: observed.From, To: observed.To, Source: result.Source, ResolutionSeconds: result.ResolutionSeconds,
		Bytes: observed.Bytes, Packets: observed.Packets, ObservedRecords: observed.ObservedRecords, ObservedAddresses: observed.ObservedAddresses,
		ObservedExporters: len(observedExporters), Sampled: totals.sampled, Citation: observed.Citation}
	return ddosProjectedWindow{observation: observed, evidence: evidence, samplingRates: samplingRates,
		thinVectorPackets: totals.insufficientVectorPackets(settings.Input.MinObservedRecords)}, ctx.Err()
}

func addDDoSExporterRates(rates map[ddosExporterRate]struct{}, exporter string, row flowstore.PlanRow) {
	rate := row.Group["sampling"]
	if rate == "1" && len(row.DDoSUnsampledExporters) != 0 {
		for _, observed := range row.DDoSUnsampledExporters {
			rates[ddosExporterRate{exporter: observed, rate: rate}] = struct{}{}
		}
		return
	}
	rates[ddosExporterRate{exporter: exporter, rate: rate}] = struct{}{}
}

type ddosWindowTotals struct {
	bytes, packets, syn, udp                                big.Int
	unclassifiedTCP, unclassifiedUDP, unclassifiedTransport big.Int
	applicationBytes, applicationPackets                    big.Int
	unknownApplicationBytes, unknownApplicationPackets      big.Int
	records                                                 int
	sampled                                                 bool
	sampledRecords                                          map[ddosExporterRate]int
	sampledVectors                                          map[ddosSampledVector]*ddosVectorSupport
	addresses                                               map[netip.Addr]bool
	services                                                map[string]*big.Int
}

func (total *ddosWindowTotals) add(settings ddosAssessmentSettings, row flowstore.PlanRow, exporter string) error {
	protected, addrErr := netip.ParseAddr(row.Group[settings.SideField])
	sampling, sampleErr := strconv.ParseUint(row.Group["sampling"], 10, 64)
	records, countErr := strconv.Atoi(row.Metrics["flows:total"])
	bytes, bytesOK := ddosWindowCounter(row.Metrics["bytes:total"])
	packets, packetsOK := ddosWindowCounter(row.Metrics["packets:total"])
	if row.Other || addrErr != nil || !settings.Target.Contains(protected) || sampleErr != nil || sampling == 0 ||
		countErr != nil || records < 1 || records > math.MaxInt-total.records || !bytesOK || !packetsOK {
		return anomaly.ErrDDoSCoverage
	}
	protocol, found := row.Group["transport"]
	if !found {
		return anomaly.ErrDDoSCoverage
	}
	total.bytes.Add(&total.bytes, bytes)
	total.packets.Add(&total.packets, packets)
	total.records += records
	total.addresses[protected] = true
	source := ddosExporterRate{exporter: exporter, rate: row.Group["sampling"]}
	if sampling > 1 {
		total.sampled = true
		if !settings.Cited {
			if total.sampledRecords == nil {
				total.sampledRecords = make(map[ddosExporterRate]int)
			}
			total.sampledRecords[source] += records
		}
	}
	var vector ddosTrafficVector
	switch protocol {
	case "tcp":
		flags, err := strconv.ParseUint(row.Group["tcp_flags"], 10, 8)
		if err != nil {
			return anomaly.ErrDDoSCoverage
		}
		if flags == 0 {
			total.unclassifiedTCP.Add(&total.unclassifiedTCP, packets)
		}
		if flags&2 != 0 && flags&0x15 == 0 {
			total.syn.Add(&total.syn, packets)
			vector.class = anomaly.DDoSSYN
		} else if err := total.addApplicationFlow(settings.Input.Application, row.Group["dst_port"], true, bytes, packets); err != nil {
			return err
		}
	case "", "0":
		total.unclassifiedTransport.Add(&total.unclassifiedTransport, packets)
		if !settings.Cited {
			return total.addApplicationFlow(settings.Input.Application, row.Group["dst_port"], false, bytes, packets)
		}
	case "udp":
		port, err := strconv.ParseUint(row.Group["src_port"], 10, 16)
		if err != nil {
			return anomaly.ErrDDoSCoverage
		}
		total.udp.Add(&total.udp, packets)
		if port == 0 {
			total.unclassifiedUDP.Add(&total.unclassifiedUDP, packets)
		}
		if service := anomaly.DDoSReflectionService(port); service != "" {
			if total.services[service] == nil {
				total.services[service] = new(big.Int)
			}
			total.services[service].Add(total.services[service], packets)
			vector = ddosTrafficVector{anomaly.DDoSReflection, service}
		}
	}
	if sampling > 1 && total.sampledVectors != nil && vector.class != "" && packets.Sign() > 0 {
		key := ddosSampledVector{source, vector}
		support := total.sampledVectors[key]
		if support == nil {
			support = new(ddosVectorSupport)
			total.sampledVectors[key] = support
		}
		support.records += records
		support.packets.Add(&support.packets, packets)
	}
	return nil
}

func (total *ddosWindowTotals) insufficientVectorPackets(minimum int) map[ddosTrafficVector]*big.Int {
	var thin map[ddosTrafficVector]*big.Int
	for key, support := range total.sampledVectors {
		if support.records >= minimum {
			continue
		}
		if thin == nil {
			thin = make(map[ddosTrafficVector]*big.Int)
		}
		if thin[key.vector] == nil {
			thin[key.vector] = new(big.Int)
		}
		thin[key.vector].Add(thin[key.vector], &support.packets)
	}
	return thin
}

func (total *ddosWindowTotals) addApplicationFlow(binding *flow.DDoSApplicationBinding, destination string, tcpKnown bool, bytes, packets *big.Int) error {
	if binding == nil {
		return nil
	}
	port, err := strconv.ParseUint(destination, 10, 16)
	if err != nil {
		return anomaly.ErrDDoSCoverage
	}
	onBoundPort := port == uint64(binding.Port)
	switch {
	case port == 0 || onBoundPort && !tcpKnown:
		total.unknownApplicationBytes.Add(&total.unknownApplicationBytes, bytes)
		total.unknownApplicationPackets.Add(&total.unknownApplicationPackets, packets)
	case onBoundPort:
		total.applicationBytes.Add(&total.applicationBytes, bytes)
		total.applicationPackets.Add(&total.applicationPackets, packets)
	}
	return nil
}

func ddosWindowCounter(text string) (*big.Int, bool) {
	if len(text) == 0 || len(text) > 64 || text[0] < '0' || text[0] > '9' {
		return nil, false
	}
	value, ok := new(big.Int).SetString(text, 10)
	return value, ok
}
