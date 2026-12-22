// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package slo is the S45 (F42) SLO + business-impact engine: OpenSLO-
// compatible SLI/SLO definitions over the network signals probectl already
// collects (synthetic results, and counters in the tenant's own metric store),
// error budgets, multi-window multi-burn-rate
// alerting (the Google SRE method), and service/team (business-unit) mapping.
//
// Conformance (the S45 watch-out — conform, don't diverge): definitions are
// the OpenSLO v1 document shape (apiVersion openslo/v1, kind SLO) restricted
// to the subset probectl evaluates — ratioMetric indicators with the
// Occurrences budgeting method over a rolling time window with one target
// objective. An indicator reads either the tenant's synthetic results
// (metricSource type probectl) or counters in its own metric store
// (metricSource type prometheus, ratioMetric.counter true). Import validates strictly; export emits the same shape, so
// definitions round-trip losslessly between probectl and other OpenSLO
// tooling. Fields outside the subset are rejected loudly, never silently
// dropped.
package slo

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Document is the OpenSLO v1 SLO document (the evaluated subset).
type Document struct {
	APIVersion string   `yaml:"apiVersion" json:"apiVersion"`
	Kind       string   `yaml:"kind" json:"kind"`
	Metadata   Metadata `yaml:"metadata" json:"metadata"`
	Spec       Spec     `yaml:"spec" json:"spec"`
}

// Metadata names the SLO; labels carry the business mapping (team), and the
// burn-windows annotation can give the SLO its own burn-rate ladder.
type Metadata struct {
	Name        string            `yaml:"name" json:"name"`
	DisplayName string            `yaml:"displayName,omitempty" json:"displayName,omitempty"`
	Labels      map[string]string `yaml:"labels,omitempty" json:"labels,omitempty"`
	Annotations map[string]string `yaml:"annotations,omitempty" json:"annotations,omitempty"`
}

// burnWindowsAnnotation gives one SLO its own burn-rate ladder (FX-48, F42),
// in the PROBECTL_SLO_BURN_WINDOWS format, such as
// "fast:1h/5m@14.4:critical,slow:3d/6h@1:warning". Without it the SLO uses
// the deployment's ladder.
const burnWindowsAnnotation = "probectl.io/burn-windows"

// Spec is the OpenSLO SLO spec subset.
type Spec struct {
	Description     string       `yaml:"description,omitempty" json:"description,omitempty"`
	Service         string       `yaml:"service" json:"service"`
	Indicator       Indicator    `yaml:"indicator" json:"indicator"`
	TimeWindow      []TimeWindow `yaml:"timeWindow" json:"timeWindow"`
	BudgetingMethod string       `yaml:"budgetingMethod" json:"budgetingMethod"`
	Objectives      []Objective  `yaml:"objectives" json:"objectives"`
}

// Indicator is an inline SLI definition.
type Indicator struct {
	Metadata Metadata      `yaml:"metadata" json:"metadata"`
	Spec     IndicatorSpec `yaml:"spec" json:"spec"`
}

// IndicatorSpec carries the ratio metric (good/total).
type IndicatorSpec struct {
	RatioMetric *RatioMetric `yaml:"ratioMetric" json:"ratioMetric"`
}

// RatioMetric is good-over-total. A prometheus indicator may count bad
// instead of good, and declares its sources counters (OpenSLO's
// ratioMetric.counter).
type RatioMetric struct {
	Counter *bool      `yaml:"counter,omitempty" json:"counter,omitempty"`
	Good    *MetricRef `yaml:"good,omitempty" json:"good,omitempty"`
	Bad     *MetricRef `yaml:"bad,omitempty" json:"bad,omitempty"`
	Total   MetricRef  `yaml:"total" json:"total"`
}

// MetricRef wraps a metric source.
type MetricRef struct {
	MetricSource MetricSource `yaml:"metricSource" json:"metricSource"`
}

// MetricSource is where an SLI's events come from. Type probectl is a
// synthetic stream: spec keys "target" (probe target; trailing '*' wildcard
// allowed) or "test_id", optional "canary_type" (icmp|http|dns|...; empty =
// any), and for the GOOD metric "outcome: success". Type prometheus is a
// counter in the tenant's own metric store: the one spec key "query" is a
// series selector such as http_requests_total{service="checkout"}.
type MetricSource struct {
	Type string            `yaml:"type" json:"type"`
	Spec map[string]string `yaml:"spec" json:"spec"`
}

// TimeWindow is a rolling window ("30d", "7d", "1h", ...).
type TimeWindow struct {
	Duration  string `yaml:"duration" json:"duration"`
	IsRolling bool   `yaml:"isRolling" json:"isRolling"`
}

// Objective is the target ratio (0..1).
type Objective struct {
	DisplayName string  `yaml:"displayName,omitempty" json:"displayName,omitempty"`
	Target      float64 `yaml:"target" json:"target"`
}

// SLO is the validated, evaluation-ready form of a Document.
type SLO struct {
	Name        string
	DisplayName string
	Service     string
	Team        string // metadata.labels["team"] — the BU/showback mapping
	Description string

	CanaryType string // "" = any
	Target     string // probe target; trailing '*' = prefix match ("" when test_id selects)
	TestID     string // exact server test definition id (DPR-066); "" = any
	// Metric is set for an SLI read from counters in the tenant's own metric
	// store (FX-48, F42); such an SLO is never fed synthetic results.
	Metric *MetricRatio
	// TenantID binds the definition to one tenant (metadata.labels.tenant,
	// DPR-068): only that tenant's results feed it and only that tenant sees
	// it. "" = deployment-wide, allowed in the single-tenant profile only.
	TenantID  string
	Objective float64
	Window    time.Duration
	// Authored marks a definition the tenant created through the API, CLI or
	// UI (FX-48), as opposed to one from the deployment's definitions directory.
	Authored bool

	// windows is the SLO's own burn-rate ladder; nil uses the engine's.
	windows []burnWindow

	doc Document // the source document (lossless export)
}

// sameSelector reports whether two definitions feed on the same results.
func (s SLO) sameSelector(o SLO) bool {
	return s.CanaryType == o.CanaryType && s.Target == o.Target && s.TestID == o.TestID && s.Metric.String() == o.Metric.String()
}

// sameDefinition reports whether two definitions judge those results alike.
func (s SLO) sameDefinition(o SLO) bool {
	return s.sameSelector(o) && s.Objective == o.Objective && s.Window == o.Window && s.Service == o.Service &&
		sameLadder(s.windows, o.windows)
}

func sameLadder(a, b []burnWindow) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// documentBurnWindows reads the SLO's own burn-rate ladder from its
// annotation; nil means the deployment's ladder.
func documentBurnWindows(d Document) ([]burnWindow, error) {
	raw := strings.TrimSpace(d.Metadata.Annotations[burnWindowsAnnotation])
	if raw == "" {
		return nil, nil
	}
	ladder, err := ParseBurnWindows(raw)
	if err != nil {
		return nil, fmt.Errorf("slo %s: metadata.annotations[%s]: %s", d.Metadata.Name, burnWindowsAnnotation,
			strings.TrimPrefix(err.Error(), "slo: "))
	}
	return ladder.windows, nil
}

// MaxAuthoredBytes bounds one tenant-authored OpenSLO document.
const MaxAuthoredBytes = 64 << 10

// authoredName is the name a tenant may give its own SLO: a DNS label, the
// form OpenSLO names take and the store enforces.
var authoredName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ParseAuthored validates one tenant-authored OpenSLO v1 document (YAML or
// JSON) and binds it to tenant: metadata.labels.tenant must be empty or the
// tenant itself, and it is set to the tenant in the returned definition and
// its canonical YAML, which is what the store keeps.
func ParseAuthored(raw []byte, tenant string) (SLO, string, error) {
	if tenant == "" {
		return SLO{}, "", fmt.Errorf("slo: a tenant is required")
	}
	if len(raw) == 0 || len(raw) > MaxAuthoredBytes {
		return SLO{}, "", fmt.Errorf("slo: the document must be 1 to %d bytes", MaxAuthoredBytes)
	}
	if docs := splitDocs(string(raw)); len(docs) != 1 {
		return SLO{}, "", fmt.Errorf("slo: send exactly one OpenSLO document")
	}
	def, err := Parse(raw)
	if err != nil {
		return SLO{}, "", err
	}
	if !authoredName.MatchString(def.Name) {
		return SLO{}, "", fmt.Errorf("slo: metadata.name %q must be lowercase letters, digits and inner hyphens, at most 63 characters", def.Name)
	}
	if def.TenantID != "" && def.TenantID != tenant {
		return SLO{}, "", fmt.Errorf("slo %s: metadata.labels.tenant names another tenant; leave it empty", def.Name)
	}
	if def.doc.Metadata.Labels == nil {
		def.doc.Metadata.Labels = map[string]string{}
	}
	def.doc.Metadata.Labels["tenant"] = tenant
	def.TenantID, def.Authored = tenant, true
	canonical, err := def.Export()
	if err != nil {
		return SLO{}, "", err
	}
	return def, string(canonical), nil
}

// Parse validates one OpenSLO YAML document into an SLO (strict — the
// conformance watch-out: out-of-subset fields fail loudly).
func Parse(raw []byte) (SLO, error) {
	var d Document
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&d); err != nil {
		return SLO{}, fmt.Errorf("slo: parse OpenSLO document: %w", err)
	}
	return fromDocument(d)
}

func fromDocument(d Document) (SLO, error) {
	switch {
	case d.APIVersion != "openslo/v1":
		return SLO{}, fmt.Errorf("slo: unsupported apiVersion %q (want openslo/v1)", d.APIVersion)
	case d.Kind != "SLO":
		return SLO{}, fmt.Errorf("slo: unsupported kind %q (want SLO)", d.Kind)
	case d.Metadata.Name == "":
		return SLO{}, fmt.Errorf("slo: metadata.name is required")
	case d.Spec.Service == "":
		return SLO{}, fmt.Errorf("slo %s: spec.service is required", d.Metadata.Name)
	case d.Spec.BudgetingMethod != "Occurrences":
		return SLO{}, fmt.Errorf("slo %s: budgetingMethod %q unsupported (probectl evaluates Occurrences)", d.Metadata.Name, d.Spec.BudgetingMethod)
	case len(d.Spec.TimeWindow) != 1 || !d.Spec.TimeWindow[0].IsRolling:
		return SLO{}, fmt.Errorf("slo %s: exactly one rolling timeWindow is required", d.Metadata.Name)
	case len(d.Spec.Objectives) != 1:
		return SLO{}, fmt.Errorf("slo %s: exactly one objective is required", d.Metadata.Name)
	case d.Spec.Indicator.Spec.RatioMetric == nil:
		return SLO{}, fmt.Errorf("slo %s: indicator must declare a ratioMetric", d.Metadata.Name)
	}
	target := d.Spec.Objectives[0].Target
	if target <= 0 || target >= 1 {
		return SLO{}, fmt.Errorf("slo %s: objective target must be in (0,1)", d.Metadata.Name)
	}
	window, err := ParseWindow(d.Spec.TimeWindow[0].Duration)
	if err != nil {
		return SLO{}, fmt.Errorf("slo %s: %w", d.Metadata.Name, err)
	}
	probe, metric, err := parseIndicator(d.Metadata.Name, d.Spec.Indicator.Spec.RatioMetric)
	if err != nil {
		return SLO{}, err
	}
	windows, err := documentBurnWindows(d)
	if err != nil {
		return SLO{}, err
	}
	return SLO{
		Name:        d.Metadata.Name,
		DisplayName: d.Metadata.DisplayName,
		Service:     d.Spec.Service,
		Team:        d.Metadata.Labels["team"],
		TenantID:    strings.TrimSpace(d.Metadata.Labels["tenant"]),
		Description: d.Spec.Description,
		CanaryType:  probe.canaryType,
		Target:      probe.target,
		TestID:      probe.testID,
		Metric:      metric,
		Objective:   target,
		Window:      window,
		windows:     windows,
		doc:         d,
	}, nil
}

// probeSelector is the synthetic stream a probectl indicator reads.
type probeSelector struct{ canaryType, target, testID string }

// parseIndicator reads the ratio metric as a synthetic (probectl) or a
// metric-store (prometheus) indicator; the total's type decides which.
func parseIndicator(name string, rm *RatioMetric) (probeSelector, *MetricRatio, error) {
	if strings.EqualFold(rm.Total.MetricSource.Type, metricSourceType) {
		metric, err := parseMetricRatio(name, rm)
		return probeSelector{}, metric, err
	}
	probe, err := parseProbeRatio(name, rm)
	return probe, nil, err
}

func parseProbeRatio(name string, rm *RatioMetric) (probeSelector, error) {
	switch {
	case rm.Counter != nil:
		return probeSelector{}, fmt.Errorf("slo %s: ratioMetric.counter applies to prometheus metric sources only", name)
	case rm.Bad != nil:
		return probeSelector{}, fmt.Errorf("slo %s: a probectl indicator counts good results; bad applies to prometheus metric sources only", name)
	case rm.Good == nil:
		return probeSelector{}, fmt.Errorf("slo %s: good metric must declare outcome: success", name)
	}
	for _, src := range []MetricSource{rm.Good.MetricSource, rm.Total.MetricSource} {
		if src.Type != "probectl" {
			return probeSelector{}, fmt.Errorf("slo %s: metricSource.type %q unsupported (want probectl or prometheus)", name, src.Type)
		}
	}
	goodSpec, totalSpec := rm.Good.MetricSource.Spec, rm.Total.MetricSource.Spec
	// The spec is a free map to the decoder, so a misspelled key would pass
	// unseen and the SLO would count more than its author asked for.
	if err := knownSpecKeys(name, "good", goodSpec, "outcome", "target", "test_id", "canary_type"); err != nil {
		return probeSelector{}, err
	}
	if err := knownSpecKeys(name, "total", totalSpec, "target", "test_id", "canary_type"); err != nil {
		return probeSelector{}, err
	}
	if goodSpec["outcome"] != "success" {
		return probeSelector{}, fmt.Errorf("slo %s: good metric must declare outcome: success", name)
	}
	probeTarget, testID := totalSpec["target"], totalSpec["test_id"]
	if probeTarget != goodSpec["target"] || testID != goodSpec["test_id"] {
		return probeSelector{}, fmt.Errorf("slo %s: good and total must share the same target and test_id", name)
	}
	if probeTarget == "" && testID == "" {
		return probeSelector{}, fmt.Errorf("slo %s: good and total must name a non-empty target or test_id", name)
	}
	if goodSpec["canary_type"] != totalSpec["canary_type"] {
		return probeSelector{}, fmt.Errorf("slo %s: good and total must share canary_type", name)
	}
	return probeSelector{canaryType: totalSpec["canary_type"], target: probeTarget, testID: testID}, nil
}

func knownSpecKeys(name, role string, spec map[string]string, known ...string) error {
	for _, key := range slices.Sorted(maps.Keys(spec)) {
		if !slices.Contains(known, key) {
			return fmt.Errorf("slo %s: %s.metricSource.spec does not take %q (it takes %s)", name, role, key, strings.Join(known, ", "))
		}
	}
	return nil
}

// Export emits the SLO back as its OpenSLO v1 YAML document (lossless: the
// original document is preserved through import).
func (s SLO) Export() ([]byte, error) {
	out, err := yaml.Marshal(s.doc)
	if err != nil {
		return nil, fmt.Errorf("slo: export %s: %w", s.Name, err)
	}
	return out, nil
}

// ForTenant reports whether the definition applies to tenant: bound
// definitions apply to their own tenant only, unbound ones to every tenant
// (single-tenant deployments).
func (s SLO) ForTenant(tenant string) bool {
	return s.TenantID == "" || s.TenantID == tenant
}

// Matches reports whether a synthetic result feeds this SLI. A definition that
// names a test_id feeds only results stamped with that exact id (DPR-066: for
// HTTP canaries the target is the host, so two definitions against one host
// are told apart only by their test id); a target, when given, must match too.
func (s SLO) Matches(canaryType, target, testID string) bool {
	if s.Metric != nil {
		return false // read from the tenant's metric store, never from results
	}
	if s.CanaryType != "" && s.CanaryType != canaryType {
		return false
	}
	if s.TestID != "" {
		return s.TestID == testID && (s.Target == "" || s.TargetMatches(target))
	}
	return s.TargetMatches(target)
}

// TargetMatches checks only the probe target (trailing '*' = prefix match) —
// used by the S43 what-if seam, where canary type is irrelevant.
func (s SLO) TargetMatches(target string) bool {
	if s.Metric != nil {
		return false
	}
	if strings.HasSuffix(s.Target, "*") {
		return strings.HasPrefix(target, strings.TrimSuffix(s.Target, "*"))
	}
	return s.Target == target
}

// ParseWindow parses OpenSLO durations: "30d", "4w", "12h", "30m", "90s".
func ParseWindow(raw string) (time.Duration, error) {
	if len(raw) < 2 {
		return 0, fmt.Errorf("slo: invalid duration %q", raw)
	}
	unit := raw[len(raw)-1]
	n, err := strconv.Atoi(raw[:len(raw)-1])
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("slo: invalid duration %q", raw)
	}
	switch unit {
	case 's':
		return time.Duration(n) * time.Second, nil
	case 'm':
		return time.Duration(n) * time.Minute, nil
	case 'h':
		return time.Duration(n) * time.Hour, nil
	case 'd':
		return time.Duration(n) * 24 * time.Hour, nil
	case 'w':
		return time.Duration(n) * 7 * 24 * time.Hour, nil
	}
	return 0, fmt.Errorf("slo: invalid duration unit in %q (want s|m|h|d|w)", raw)
}
