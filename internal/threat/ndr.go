// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package threat

// The NDR-lite behavioral detection engine (S42, F37): stateful, tenant-
// scoped detectors over the signal substrate probectl already collects —
// DNS lookups (S12 canaries + S21 eBPF L7), flow records (S38), eBPF flows
// (S20), TLS posture (S27, via the existing posture pipeline), threat-intel
// (S28) and the topology service map (S30).
//
// Design constraints (the S42 watch-outs, in order of importance):
//
//   - SIGNALS, NEVER BLOCKS (guardrail 9). The engine emits incident.Signal
//     values; there is no enforcement surface anywhere in this package.
//   - False-positive management is first-class: every detector has tunable
//     thresholds (rules.go), confidence scoring with evidence attributes
//     (the analyst sees WHY), per-(rule, entity) suppression windows, and
//     cold-start minimum-sample guards so empty baselines never fire.
//   - Tenant isolation: all state is partitioned by tenant_id; an entity in
//     one tenant can never influence another's detections (guardrail 1).
//   - Bounded memory: per-tenant entity maps cap out and evict the stalest
//     entry; windows are rings. The engine is rebuildable from the stream.

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/l7redact"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/topology"
)

// IntelSource scores an IP against threat intel (satisfied by
// *opendata.IOCStore). nil disables intel-backed detections gracefully.
type IntelSource interface {
	ScoreIP(ip string) []opendata.IOCMatch
}

// NeighborSource exposes the tenant-bound topology service map (S30): known
// service relationships of a node. The lateral detector treats known neighbors
// as EXPECTED traffic — they never count toward fan-out (false-positive
// control). nil means no exclusions.
type NeighborSource interface {
	ForTenant(tenant string) (topology.TenantStore, error)
}

// DNSObservation is one resolved name: from a DNS canary result (S12) or an
// eBPF L7 DNS call (S21). Source is the looking-up entity (agent/host/IP).
type DNSObservation struct {
	Source string
	// QName is the STORED form of the name: under L7 metadata redaction
	// templated left of its registered domain, or only the registered domain
	// under the regulated profile (D-65). Summaries quote it, never a raw name.
	QName string
	At    time.Time
	// Features, when the producer computed them from the raw name (the eBPF
	// agent does), carry the detectors' signal: they score on these, so the
	// raw name never has to leave the agent.
	Features *DNSFeatures
}

// DNSFeatures are the raw-name detector features (see internal/ebpf l7dns.go):
// entropy and length of the first label, the name's byte length, and opaque
// tokens that compare equal for equal names / subdomains.
type DNSFeatures struct {
	FirstLabelEntropy float64
	FirstLabelLength  int
	QNameBytes        int
	NameToken         string
	SubdomainToken    string
}

// FlowObservation is one normalized flow/edge sample: from a flow record
// (S38) or an eBPF flow (S20). DstASN may be zero (unenriched).
type FlowObservation struct {
	Src       string
	SrcPort   uint16 // 0 when it is not known
	Dst       string
	DstPort   uint16
	Transport string // "tcp", "udp" or a number; empty when it is not known
	DstASN    uint32
	Bytes     uint64
	At        time.Time
}

// Engine evaluates the rule set over observations and emits threat-plane
// signals. Safe for concurrent use.
type Engine struct {
	// mu guards ONLY the tenants registry (lookup/creation). It is held for
	// the O(1) map access and released before any detector runs; the per-flow
	// work then serializes on the tenant's OWN lock (tenantState.mu). A single
	// engine-wide lock over every detector meant one tenant's expensive scan
	// stalled every other tenant's ObserveFlow — a cross-tenant latency
	// coupling (ING-18, docs/guardrails.md G7-1: one tenant's work must not
	// degrade another's).
	mu      sync.Mutex
	all     []DetectionRule              // merged set incl. disabled (DPR-075 read-back)
	rules   map[RuleKind][]DetectionRule // immutable after NewEngine (no lock)
	intel   IntelSource                  // concurrency-safe reads (opendata RWMutex)
	topo    NeighborSource               // concurrency-safe reads (topology store)
	tenants map[string]*tenantState
	clock   func() time.Time

	// maxEntities bounds each rule's per-tenant entities.
	maxEntities int
}

// DefaultMaxEntitiesPerTenant bounds each detector's tracked entities per
// tenant (stalest evicted) — bounded memory under cardinality attacks.
const DefaultMaxEntitiesPerTenant = 4096

// NewEngine builds the engine over the loaded rules. intel and topo are
// optional context sources (nil degrades the respective detections, never
// errors — graceful degradation, guardrail 10).
func NewEngine(rules []DetectionRule, intel IntelSource, topo NeighborSource) *Engine {
	byKind := map[RuleKind][]DetectionRule{}
	all := append([]DetectionRule(nil), rules...)
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	for _, r := range rules {
		if r.On() {
			byKind[r.Kind] = append(byKind[r.Kind], r)
		}
	}
	return &Engine{
		rules:       byKind,
		all:         all,
		intel:       intel,
		topo:        topo,
		tenants:     map[string]*tenantState{},
		clock:       time.Now,
		maxEntities: DefaultMaxEntitiesPerTenant,
	}
}

// AllRules returns the merged rule set INCLUDING rules the overlay switched
// off (enabled: false), sorted by ID — so an operator can read back that a
// default is off by their own tuning rather than missing (DPR-075).
func (e *Engine) AllRules() []DetectionRule { return append([]DetectionRule(nil), e.all...) }

// Rules returns the active (enabled) rules, sorted by ID — the engine's
// effective configuration for logs/docs.
func (e *Engine) Rules() []DetectionRule {
	var out []DetectionRule
	for _, rs := range e.rules {
		out = append(out, rs...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// --- per-tenant state ---

type dnsEntry struct {
	at        time.Time
	name      string // the stored form: what a summary may quote
	key       string // what makes it distinct: the raw-name token, else the name
	generated bool
}

type exfilEntry struct {
	at    time.Time
	sub   string
	bytes int
}

type beaconState struct {
	arrivals []time.Time // ring, newest last (cap beaconRing)
	touched  time.Time
	from     []uint16 // the source ports of the latest TCP connections, newest last (cap beaconRing)
}

// goesOn says whether an observation is about a TCP connection that was seen before. A router reports one that stays
// open by its own clock, once a minute, and keepalives come by the clock, too. Only a new connection says that somebody
// called again.
func (st *beaconState) goesOn(obs FlowObservation) bool {
	if obs.Transport != "tcp" || obs.SrcPort == 0 {
		return false
	}
	if slices.Contains(st.from, obs.SrcPort) {
		return true
	}
	if st.from = append(st.from, obs.SrcPort); len(st.from) > beaconRing {
		st.from = st.from[len(st.from)-beaconRing:]
	}
	return false
}

type ewmaState struct {
	ewma    float64
	samples int
	touched time.Time
}

type lateralState struct {
	dsts     map[string]time.Time // internal destination -> last seen (bounded; see lateralCap)
	touched  time.Time
	postFire int // flows absorbed by the O(1) post-fire short-circuit (ING-18)
}

type dnsState struct {
	entries []dnsEntry // pruned to the rule window
	touched time.Time
}

type exfilState struct {
	entries []exfilEntry
	touched time.Time
}

type tenantState struct {
	// mu serializes this tenant's detector state ONLY; a different tenant's
	// state has its own mu, so cross-tenant ObserveFlow/ObserveDNS never
	// contend (ING-18, docs/guardrails.md G7-1).
	mu sync.Mutex
	// Each rule keeps its own history: two rules of one kind may watch
	// different windows, and each must count an observation once.
	dga      map[string]*dnsState     // by rule|source
	exfil    map[string]*exfilState   // by rule|source|registered-domain
	beacon   map[string]*beaconState  // by rule|src|dst:port
	egress   map[string]*ewmaState    // by rule|src
	lateral  map[string]*lateralState // by rule|src
	suppress map[string]time.Time     // rule|entity -> quiet-until
	probed   map[string]time.Time     // dst:port of the tenant's own tests -> last sent
}

// entityKey names one entity's history under one rule.
func entityKey(rule DetectionRule, entity string) string { return rule.ID + "|" + entity }

// entityCap is how many entities all rules of a kind may track together.
func (e *Engine) entityCap(kind RuleKind) int { return e.maxEntities * len(e.rules[kind]) }

const beaconRing = 32
const maxWindowEntries = 512

// tenant returns (creating if absent) the per-tenant state. Only this brief
// registry access is serialized on e.mu; the caller then takes the returned
// state's own lock for the detector work (ING-18).
func (e *Engine) tenant(id string) *tenantState {
	e.mu.Lock()
	defer e.mu.Unlock()
	ts, ok := e.tenants[id]
	if !ok {
		ts = &tenantState{
			dga:      map[string]*dnsState{},
			exfil:    map[string]*exfilState{},
			beacon:   map[string]*beaconState{},
			egress:   map[string]*ewmaState{},
			lateral:  map[string]*lateralState{},
			suppress: map[string]time.Time{},
			probed:   map[string]time.Time{},
		}
		e.tenants[id] = ts
	}
	return ts
}

// evictStalest keeps m under cap by dropping the least-recently-touched key.
func evictStalest[V any](m map[string]V, capacity int, touched func(V) time.Time) {
	if len(m) <= capacity {
		return
	}
	var oldestK string
	var oldestT time.Time
	first := true
	for k, v := range m {
		if t := touched(v); first || t.Before(oldestT) {
			oldestK, oldestT, first = k, t, false
		}
	}
	delete(m, oldestK)
}

// quiet reports whether (rule, entity) is still inside its post-fire
// suppression window WITHOUT arming it — the read-only companion to
// suppressed. The suppression deadline that firing armed doubles as the
// "already fired" marker, so a detector can cheaply skip re-evaluating an
// entity that cannot fire again yet (ING-18).
func (ts *tenantState) quiet(rule DetectionRule, entity string, at time.Time) bool {
	until, ok := ts.suppress[entityKey(rule, entity)]
	return ok && at.Before(until)
}

// suppressed reports (and records) the per-(rule, entity) re-fire window.
// The first call for a quiet pair arms the window and returns false.
func (ts *tenantState) suppressed(rule DetectionRule, entity string, at time.Time) bool {
	key := entityKey(rule, entity)
	if until, ok := ts.suppress[key]; ok && at.Before(until) {
		return true
	}
	ts.suppress[key] = at.Add(rule.Suppress)
	// Opportunistic pruning keeps the map bounded.
	if len(ts.suppress) > 4*DefaultMaxEntitiesPerTenant {
		for k, until := range ts.suppress {
			if at.After(until) {
				delete(ts.suppress, k)
			}
		}
	}
	return false
}

// --- signal construction ---

func clampConfidence(c int) int {
	if c > 100 {
		return 100
	}
	if c < 0 {
		return 0
	}
	return c
}

func (e *Engine) signal(tenant string, rule DetectionRule, entity, title, summary string,
	confidence int, at time.Time, evidence map[string]string) incident.Signal {
	attrs := map[string]string{
		"detector.rule":         rule.ID,
		"detector.rule_version": strconv.Itoa(rule.Version),
		"detector.kind":         string(rule.Kind),
		"detector.confidence":   strconv.Itoa(clampConfidence(confidence)),
	}
	for k, v := range evidence {
		attrs[k] = v
	}
	return incident.Signal{
		TenantID:   tenant,
		Plane:      "threat",
		Kind:       "ndr." + string(rule.Kind),
		Severity:   incident.Severity(rule.Severity),
		Title:      title,
		Summary:    summary,
		Target:     entity,
		Attributes: attrs,
		OccurredAt: at,
	}
}

// --- DNS detectors (DGA + exfil) ---

// ObserveDNS feeds one DNS lookup through the DGA and exfil detectors.
func (e *Engine) ObserveDNS(tenant string, obs DNSObservation) []incident.Signal {
	if tenant == "" || obs.QName == "" || obs.Source == "" {
		return nil
	}
	ts := e.tenant(tenant)
	ts.mu.Lock()
	defer ts.mu.Unlock()
	var out []incident.Signal
	out = append(out, e.observeDGA(tenant, ts, obs)...)
	out = append(out, e.observeExfil(tenant, ts, obs)...)
	return out
}

func (e *Engine) observeDGA(tenant string, ts *tenantState, obs DNSObservation) []incident.Signal {
	var out []incident.Signal
	for _, rule := range e.rules[KindDNSDGA] {
		window := time.Duration(rule.Threshold("window_s", 600)) * time.Second
		id := entityKey(rule, obs.Source)
		st, ok := ts.dga[id]
		if !ok {
			st = &dnsState{}
			ts.dga[id] = st
			evictStalest(ts.dga, e.entityCap(KindDNSDGA), func(v *dnsState) time.Time { return v.touched })
		}
		st.touched = obs.At
		entropy, labelLen, key := shannonEntropy(firstLabel(obs.QName)), len(firstLabel(obs.QName)), obs.QName
		if f := obs.Features; f != nil {
			entropy, labelLen = f.FirstLabelEntropy, f.FirstLabelLength
			if f.NameToken != "" {
				key = f.NameToken
			}
		}
		gen := entropy >= rule.Threshold("entropy", 3.8) && labelLen >= 10
		st.entries = appendPruned(st.entries, dnsEntry{at: obs.At, name: obs.QName, key: key, generated: gen},
			obs.At.Add(-window), func(en dnsEntry) time.Time { return en.at })

		distinct := map[string]bool{}
		generated := 0
		for _, en := range st.entries {
			if !distinct[en.key] {
				distinct[en.key] = true
				if en.generated {
					generated++
				}
			}
		}
		total := len(distinct)
		minNames := int(rule.Threshold("min_names", 20))
		ratio := rule.Threshold("ratio", 0.5)
		if total < minNames { // cold start: never judge a thin window
			continue
		}
		observed := float64(generated) / float64(total)
		if observed < ratio {
			continue
		}
		if ts.suppressed(rule, obs.Source, obs.At) {
			continue
		}
		conf := rule.BaseConfidence + int(40*observed)
		out = append(out, e.signal(tenant, rule, obs.Source,
			rule.Name,
			fmt.Sprintf("%s resolved %d distinct names in %s; %.0f%% look algorithmically generated (e.g. %s)",
				obs.Source, total, window, 100*observed, firstGenerated(st.entries)),
			conf, obs.At, map[string]string{
				"dns.names_distinct":  strconv.Itoa(total),
				"dns.generated_ratio": fmt.Sprintf("%.2f", observed),
				"dns.example":         firstGenerated(st.entries),
			}))
	}
	return out
}

func (e *Engine) observeExfil(tenant string, ts *tenantState, obs DNSObservation) []incident.Signal {
	var out []incident.Signal
	domain := registeredDomain(obs.QName)
	sub, qbytes := strings.TrimSuffix(obs.QName, "."+domain), len(obs.QName)
	if f := obs.Features; f != nil {
		// D-65: the stored name may be only the registered domain; the
		// subdomain and length come from the raw name's features.
		sub, qbytes = f.SubdomainToken, f.QNameBytes
		if sub == "" {
			return nil // no labels left of the registered domain
		}
	}
	if domain == "" || (obs.Features == nil && domain == obs.QName) {
		return nil // bare domain lookups carry no payload labels
	}
	for _, rule := range e.rules[KindDNSExfil] {
		window := time.Duration(rule.Threshold("window_s", 600)) * time.Second
		key := entityKey(rule, obs.Source+"|"+domain)
		st, ok := ts.exfil[key]
		if !ok {
			st = &exfilState{}
			ts.exfil[key] = st
			evictStalest(ts.exfil, e.entityCap(KindDNSExfil), func(v *exfilState) time.Time { return v.touched })
		}
		st.touched = obs.At
		st.entries = appendPruned(st.entries, exfilEntry{at: obs.At, sub: sub, bytes: qbytes},
			obs.At.Add(-window), func(en exfilEntry) time.Time { return en.at })

		total := len(st.entries)
		if total < int(rule.Threshold("min_queries", 30)) {
			continue
		}
		bytes := 0
		distinct := map[string]bool{}
		for _, en := range st.entries {
			bytes += en.bytes
			distinct[en.sub] = true
		}
		uniqueRatio := float64(len(distinct)) / float64(total)
		if float64(bytes) < rule.Threshold("qname_bytes", 4096) ||
			uniqueRatio < rule.Threshold("unique_ratio", 0.9) {
			continue
		}
		if ts.suppressed(rule, obs.Source+"→"+domain, obs.At) {
			continue
		}
		conf := rule.BaseConfidence + int(30*uniqueRatio) + 10
		out = append(out, e.signal(tenant, rule, obs.Source,
			rule.Name,
			fmt.Sprintf("%s sent %d unique-subdomain queries (%d qname bytes) to *.%s in %s",
				obs.Source, len(distinct), bytes, domain, window),
			conf, obs.At, map[string]string{
				"dns.domain":       domain,
				"dns.queries":      strconv.Itoa(total),
				"dns.qname_bytes":  strconv.Itoa(bytes),
				"dns.unique_ratio": fmt.Sprintf("%.2f", uniqueRatio),
			}))
	}
	return out
}

// --- flow detectors (beaconing, egress volume, egress intel, lateral) ---

// ObserveFlow feeds one flow/edge sample through the beaconing, egress and
// lateral detectors.
func (e *Engine) ObserveFlow(tenant string, obs FlowObservation) []incident.Signal {
	if tenant == "" || obs.Src == "" || obs.Dst == "" {
		return nil
	}
	ts := e.tenant(tenant)
	ts.mu.Lock()
	defer ts.mu.Unlock()
	var out []incident.Signal
	out = append(out, e.observeBeacon(tenant, ts, obs)...)
	out = append(out, e.observeEgressVolume(tenant, ts, obs)...)
	out = append(out, e.observeEgressIntel(tenant, ts, obs)...)
	out = append(out, e.observeLateral(tenant, ts, obs)...)
	return out
}

func (e *Engine) observeBeacon(tenant string, ts *tenantState, obs FlowObservation) []incident.Signal {
	if selfTraffic(obs) { // DPR-072: a host calling itself is never a C2 callback
		return nil
	}
	var out []incident.Signal
	key := obs.Src + "→" + obs.Dst + ":" + strconv.Itoa(int(obs.DstPort))
	intel := e.bestIntel(obs.Dst)
	for _, rule := range e.rules[KindBeaconing] {
		if intel == nil && ts.periodicByDesign(rule, obs) {
			continue
		}
		id := entityKey(rule, key)
		st, ok := ts.beacon[id]
		if !ok {
			st = &beaconState{}
			ts.beacon[id] = st
			evictStalest(ts.beacon, e.entityCap(KindBeaconing), func(v *beaconState) time.Time { return v.touched })
		}
		st.touched = obs.At
		if intel == nil && st.goesOn(obs) {
			continue
		}
		st.arrivals = append(st.arrivals, obs.At)
		if len(st.arrivals) > beaconRing {
			st.arrivals = st.arrivals[len(st.arrivals)-beaconRing:]
		}
		minSamples := int(rule.Threshold("min_samples", 8))
		if len(st.arrivals) < minSamples+1 { // need minSamples INTERVALS
			continue
		}
		mean, jitter := intervalStats(st.arrivals)
		if mean < rule.Threshold("min_interval_s", 5) || mean > rule.Threshold("max_interval_s", 3600) {
			continue
		}
		maxJitter := rule.Threshold("max_jitter", 0.12)
		if jitter > maxJitter {
			continue
		}
		if ts.suppressed(rule, key, obs.At) {
			continue
		}
		// Confidence: regularity evidence + threat-intel reputation boost.
		conf := rule.BaseConfidence + int(25*(1-jitter/maxJitter))
		evidence := map[string]string{
			"beacon.interval_s": fmt.Sprintf("%.1f", mean),
			"beacon.jitter":     fmt.Sprintf("%.3f", jitter),
			"beacon.samples":    strconv.Itoa(len(st.arrivals) - 1),
			"beacon.scope":      "external",
		}
		if isInternal(obs.Dst) {
			// DPR-076: a metronome to a PRIVATE destination is far more often a
			// keepalive, a health probe or a poller than a callback (the lab's
			// first hit was Docker's own gateway every 15 s at 89%). Keep the
			// signal — internal C2 relays exist — but say so and score it down
			// by the rule's internal_penalty (default 30; 0 keeps parity).
			evidence["beacon.scope"] = "internal"
			conf -= int(rule.Threshold("internal_penalty", 30))
			if conf < 1 {
				conf = 1
			}
		}
		if intel != nil {
			conf += 20
			addIntelEvidence(evidence, *intel)
		}
		sig := e.signal(tenant, rule, key, rule.Name,
			fmt.Sprintf("%s calls %s:%d every %.0fs (jitter %.1f%%) — C2-heartbeat pattern",
				obs.Src, obs.Dst, obs.DstPort, mean, 100*jitter),
			conf, obs.At, evidence)
		if intel == nil && isInternal(obs.Dst) {
			sig.Severity = incident.SeverityInfo // most likely a health check or a poller: worth a look, not a page
		}
		out = append(out, sig)
	}
	return out
}

// ObserveProbe notes where one of the tenant's own tests went. A test repeats like a
// clock, and must not be taken for a callback.
func (e *Engine) ObserveProbe(tenant, peer string, port uint16, at time.Time) {
	if tenant == "" || peer == "" || len(e.rules[KindBeaconing]) == 0 {
		return
	}
	ts := e.tenant(tenant)
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.probed[probeKey(peer, port)] = at
	evictStalest(ts.probed, e.maxEntities, func(v time.Time) time.Time { return v })
}

func probeKey(peer string, port uint16) string {
	if ip, ok := parseEntityAddr(peer); ok {
		peer = ip.Unmap().String()
	}
	return peer + "|" + strconv.Itoa(int(port))
}

// periodicByDesign reports traffic whose job is to repeat: what the tenant's own tests
// send, and the protocols in the rule's periodic_ports list (time, monitoring, routing).
// Their answers repeat as well, and go back from the listed port to any port.
func (ts *tenantState) periodicByDesign(rule DetectionRule, obs FlowObservation) bool {
	listed := func(port uint16) bool {
		return slices.Contains(rule.Lists["periodic_ports"], strconv.Itoa(int(port)))
	}
	if listed(obs.DstPort) || obs.SrcPort != 0 && listed(obs.SrcPort) {
		return true
	}
	last, ok := ts.probed[probeKey(obs.Dst, obs.DstPort)]
	longest := time.Duration(rule.Threshold("max_interval_s", 3600)) * time.Second
	return ok && obs.At.Sub(last) <= 2*longest
}

func (e *Engine) observeEgressVolume(tenant string, ts *tenantState, obs FlowObservation) []incident.Signal {
	var out []incident.Signal
	if isInternal(obs.Dst) { // egress only
		return nil
	}
	for _, rule := range e.rules[KindEgressVolume] {
		id := entityKey(rule, obs.Src)
		st, ok := ts.egress[id]
		if !ok {
			st = &ewmaState{}
			ts.egress[id] = st
			evictStalest(ts.egress, e.entityCap(KindEgressVolume), func(v *ewmaState) time.Time { return v.touched })
		}
		st.touched = obs.At
		baseline := st.ewma
		samples := st.samples
		// Update the baseline AFTER judging (a spike must not raise its own bar).
		const alpha = 0.2
		if st.samples == 0 {
			st.ewma = float64(obs.Bytes)
		} else {
			st.ewma = alpha*float64(obs.Bytes) + (1-alpha)*st.ewma
		}
		st.samples++

		if samples < int(rule.Threshold("min_samples", 12)) { // cold start
			continue
		}
		if float64(obs.Bytes) < rule.Threshold("min_bytes", 10*1024*1024) {
			continue
		}
		factor := rule.Threshold("spike_factor", 10)
		if baseline <= 0 || float64(obs.Bytes) < factor*baseline {
			continue
		}
		if ts.suppressed(rule, obs.Src, obs.At) {
			continue
		}
		ratio := float64(obs.Bytes) / baseline
		conf := rule.BaseConfidence + int(math.Min(30, 3*ratio))
		out = append(out, e.signal(tenant, rule, obs.Src, rule.Name,
			fmt.Sprintf("%s pushed %d bytes to %s — %.0fx its own egress baseline",
				obs.Src, obs.Bytes, obs.Dst, ratio),
			conf, obs.At, map[string]string{
				"egress.bytes":          strconv.FormatUint(obs.Bytes, 10),
				"egress.baseline_bytes": fmt.Sprintf("%.0f", baseline),
				"egress.ratio":          fmt.Sprintf("%.1f", ratio),
				"egress.destination":    obs.Dst,
			}))
	}
	return out
}

func (e *Engine) observeEgressIntel(tenant string, ts *tenantState, obs FlowObservation) []incident.Signal {
	var out []incident.Signal
	if isInternal(obs.Dst) {
		return nil
	}
	for _, rule := range e.rules[KindEgressIntel] {
		var (
			conf     int
			category string
			evidence = map[string]string{"egress.destination": obs.Dst}
			hit      bool
		)
		if m := e.bestIntel(obs.Dst); m != nil && float64(m.Confidence) >= rule.Threshold("min_confidence", 50) {
			hit = true
			category = m.Category
			conf = rule.BaseConfidence + m.Confidence/3
			addIntelEvidence(evidence, *m)
		}
		if !hit && obs.DstASN != 0 {
			for _, asn := range rule.Lists["bad_asns"] {
				if asn == strconv.FormatUint(uint64(obs.DstASN), 10) {
					hit = true
					category = "bad_asn"
					conf = rule.BaseConfidence + 20
					evidence["egress.asn"] = asn
					break
				}
			}
		}
		if !hit {
			continue
		}
		if ts.suppressed(rule, obs.Src+"→"+obs.Dst, obs.At) {
			continue
		}
		out = append(out, e.signal(tenant, rule, obs.Src+"→"+obs.Dst, rule.Name,
			fmt.Sprintf("%s sends traffic to hostile infrastructure %s (%s)", obs.Src, obs.Dst, category),
			conf, obs.At, evidence))
	}
	return out
}

func (e *Engine) observeLateral(tenant string, ts *tenantState, obs FlowObservation) []incident.Signal {
	var out []incident.Signal
	if !isInternal(obs.Src) || !isInternal(obs.Dst) || obs.Src == obs.Dst {
		return nil
	}
	for _, rule := range e.rules[KindLateral] {
		if !portWatched(rule, obs.DstPort) {
			continue
		}
		window := time.Duration(rule.Threshold("window_s", 300)) * time.Second
		id := entityKey(rule, obs.Src)
		st, ok := ts.lateral[id]
		if !ok {
			st = &lateralState{dsts: map[string]time.Time{}}
			ts.lateral[id] = st
			evictStalest(ts.lateral, e.entityCap(KindLateral), func(v *lateralState) time.Time { return v.touched })
		}
		st.touched = obs.At

		// Hot-path short-circuit (ING-18): once this (rule, source) has fired it
		// is inside its suppression window and CANNOT fire again until the
		// window reopens. Re-pruning and re-counting the whole working set on
		// every subsequent flow is then pure waste — and on an unbounded map it
		// was O(destinations), so one scanner stalled the whole engine. While
		// suppressed we only bump a counter and return, so ObserveFlow is O(1)
		// no matter how many hosts a scanner sweeps. The detection is not lost:
		// it already fired and is held off by suppression policy, not dropped
		// (docs/guardrails.md G7-9 — detection stays a tunable signal).
		if ts.quiet(rule, obs.Src, obs.At) {
			st.postFire++
			continue
		}

		// Record the destination into the BOUNDED working set. lateralCap caps
		// it (stalest evicted, exactly like the other per-entity maps), so one
		// source can never grow this map without limit (docs/guardrails.md
		// G7-1). The cap sits far above the fan-out threshold, so a genuine
		// fan-out still crosses the threshold and fires before anything is
		// evicted (docs/guardrails.md G7-9).
		st.dsts[obs.Dst] = obs.At
		evictStalest(st.dsts, lateralCap(rule), func(t time.Time) time.Time { return t })
		for d, at := range st.dsts { // prune the window (bounded by lateralCap)
			if at.Before(obs.At.Add(-window)) {
				delete(st.dsts, d)
			}
		}
		// Known service relationships (S30 topology) are EXPECTED — exclude them.
		known := map[string]bool{}
		if e.topo != nil {
			if graph, err := e.topo.ForTenant(tenant); err == nil {
				for _, n := range graph.Neighbors(obs.Src, obs.At) {
					known[n] = true
				}
			}
		}
		fanout := 0
		for d := range st.dsts {
			if !known[d] {
				fanout++
			}
		}
		if fanout < int(rule.Threshold("fanout", 10)) {
			continue
		}
		if ts.suppressed(rule, obs.Src, obs.At) {
			continue
		}
		st.postFire = 0 // firing (re)arms the window; subsequent flows take the O(1) path above
		conf := rule.BaseConfidence + int(math.Min(30, float64(fanout)-rule.Threshold("fanout", 10)+10))
		out = append(out, e.signal(tenant, rule, obs.Src, rule.Name,
			fmt.Sprintf("%s reached %d distinct internal hosts on east-west ports within %s",
				obs.Src, fanout, window),
			conf, obs.At, map[string]string{
				"lateral.fanout":   strconv.Itoa(fanout),
				"lateral.port":     strconv.Itoa(int(obs.DstPort)),
				"lateral.excluded": strconv.Itoa(len(known)),
			}))
	}
	return out
}

// --- helpers ---

func (e *Engine) bestIntel(dst string) *opendata.IOCMatch {
	if e.intel == nil {
		return nil
	}
	matches := e.intel.ScoreIP(dst)
	if len(matches) == 0 {
		return nil
	}
	best := matches[0]
	for _, m := range matches[1:] {
		if m.Confidence > best.Confidence {
			best = m
		}
	}
	return &best
}

func addIntelEvidence(evidence map[string]string, m opendata.IOCMatch) {
	evidence["intel.source"] = m.Source
	evidence["intel.type"] = string(m.Type)
	evidence["intel.category"] = m.Category
	evidence["intel.indicator"] = m.Indicator
	evidence["intel.confidence"] = strconv.Itoa(m.Confidence)
	if m.License != "" {
		evidence["intel.license"] = m.License
	}
}

func portWatched(rule DetectionRule, port uint16) bool {
	ports := rule.Lists["ports"]
	if len(ports) == 0 {
		return true
	}
	p := strconv.Itoa(int(port))
	for _, w := range ports {
		if w == p {
			return true
		}
	}
	return false
}

// lateralCap bounds the distinct east-west destinations one source tracks
// (ING-18). It mirrors the 512-entry window cap the other detectors use
// (maxWindowEntries) and is always at least 4x the fan-out threshold, so a
// GENUINE fan-out crosses the threshold and fires long before the cap evicts
// anything — bounding never silently swallows a real detection
// (docs/guardrails.md G7-9). Over the cap, only the STALEST destination is
// dropped, so one source sweeping unboundedly many hosts cannot grow this map
// without limit nor make per-flow work scale with destination count
// (docs/guardrails.md G7-1).
func lateralCap(rule DetectionRule) int {
	if c := int(rule.Threshold("fanout", 10)) * 4; c > maxWindowEntries {
		return c
	}
	return maxWindowEntries
}

// appendPruned appends en and drops entries older than cutoff (and caps the
// window so a single hot entity cannot grow unbounded).
func appendPruned[T any](entries []T, en T, cutoff time.Time, at func(T) time.Time) []T {
	entries = append(entries, en)
	keep := entries[:0]
	for _, x := range entries {
		if !at(x).Before(cutoff) {
			keep = append(keep, x)
		}
	}
	if len(keep) > maxWindowEntries {
		keep = keep[len(keep)-maxWindowEntries:]
	}
	return keep
}

// intervalStats returns the mean inter-arrival (seconds) and the jitter
// (stddev/mean — coefficient of variation) of consecutive arrivals.
func intervalStats(arrivals []time.Time) (mean, jitter float64) {
	if len(arrivals) < 2 {
		return 0, math.Inf(1)
	}
	intervals := make([]float64, 0, len(arrivals)-1)
	for i := 1; i < len(arrivals); i++ {
		intervals = append(intervals, arrivals[i].Sub(arrivals[i-1]).Seconds())
	}
	var sum float64
	for _, iv := range intervals {
		sum += iv
	}
	mean = sum / float64(len(intervals))
	if mean <= 0 {
		return 0, math.Inf(1)
	}
	var ss float64
	for _, iv := range intervals {
		d := iv - mean
		ss += d * d
	}
	return mean, math.Sqrt(ss/float64(len(intervals))) / mean
}

// shannonEntropy is bits/char over the string's bytes.
func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func firstLabel(name string) string {
	if i := strings.IndexByte(name, '.'); i > 0 {
		return name[:i]
	}
	return name
}

// registeredDomain is the domain the exfil detector groups by: the ICANN
// registered domain (eTLD+1) from the compiled-in public-suffix list, the same
// rule the eBPF agent keys its subdomain tokens on and the ingest strip keeps
// (l7redact.RegisteredDomain) — so "x.evil.co.uk" groups under evil.co.uk,
// not under the public suffix co.uk. Offline; nothing is fetched.
func registeredDomain(name string) string {
	return l7redact.RegisteredDomain(name)
}

// cgnatPrefix is RFC 6598 carrier-grade NAT space (100.64.0.0/10). netip's
// IsPrivate() does NOT include it, but a CGNAT host is INTERNAL (carrier /
// cloud-NAT addressing) — omitting it misclassified those hosts as external, a
// lateral-movement blind spot in the NDR signals (THREAT-001). IPv6 ULA
// (fc00::/7) is already covered by IsPrivate.
var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// labPrefix is the range that RFC 2544 sets aside for test networks. It is never on the
// internet, and labs and some VPN clients number their inside with it.
var labPrefix = netip.MustParsePrefix("198.18.0.0/15")

// isInternal reports whether addr is private/loopback/link-local/ULA/CGNAT, or a lab's.
// Non-IP entities (hostnames from eBPF edges) are treated as internal —
// they are resolved service names inside the cluster.
func isInternal(addr string) bool {
	ip, ok := parseEntityAddr(addr)
	if !ok {
		// A non-IP entity (e.g. a Kubernetes service name foo.svc.cluster.local)
		// is an internal destination, not an egress target (THREAT-001) — firing
		// the egress detectors on it would be a false positive.
		return true
	}
	ip = ip.Unmap()
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || cgnatPrefix.Contains(ip) || labPrefix.Contains(ip)
}

// parseEntityAddr parses a flow entity that may be a bare IP (IPv4, or IPv6 in
// full OR compressed form), a bracketed [IPv6]:port, or an IPv4:port. It uses
// netip directly (ParseAddrPort, then ParseAddr) rather than cutting on ":" —
// ING-33: a naive cut-on-":" mangled a full-form IPv6 (one with no "::") into an
// unparseable string, so a genuine PUBLIC IPv6 destination was then classified
// internal and silently escaped the egress detectors. Robust parsing classifies
// it by its actual range (public IPv6 -> external -> egress fires).
func parseEntityAddr(addr string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr(), true
	}
	if ip, err := netip.ParseAddr(addr); err == nil {
		return ip, true
	}
	return netip.Addr{}, false
}

// selfTraffic reports a flow whose two ends are the same host, or whose
// destination is a loopback address: a process talking to itself — liveness
// probes, sidecars, a local datastore listener — cannot be a command-and-control
// callback however metronomic it is. Before DPR-072 the lab's ClickHouse pod
// probing its own TLS port every 5s produced a 64%-confidence "C2-heartbeat
// pattern" detection, an incident, and a SIEM event.
func selfTraffic(obs FlowObservation) bool {
	if obs.Src == obs.Dst {
		return true
	}
	ip, ok := parseEntityAddr(obs.Dst)
	return ok && ip.Unmap().IsLoopback()
}

func firstGenerated(entries []dnsEntry) string {
	for _, en := range entries {
		if en.generated {
			return en.name
		}
	}
	return ""
}
