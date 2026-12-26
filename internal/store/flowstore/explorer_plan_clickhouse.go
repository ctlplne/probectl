// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/store/chclient"
)

// ExplorePlan executes the structured grammar through the policy-bound reader,
// and refuses unresolved references or resource overflows without partial data.
func (c *ClickHouse) ExplorePlan(ctx context.Context, query PlanQuery) (PlanResult, error) {
	if strings.TrimSpace(query.TenantID) == "" {
		return PlanResult{}, ErrNoTenant
	}
	budget, err := explorerPlanBudget(ctx, c, query.TenantID, c)
	if err != nil {
		return PlanResult{}, err
	}
	ctx = withExplorerBudget(ctx, budget)
	ctx, cancel := context.WithTimeout(ctx, budget.ExecutionLimit)
	defer cancel()
	var vocabulary flow.QueryVocabulary
	if query.Tags != nil {
		vocabulary, err = query.Tags.Vocabulary(query.TenantID)
		if err != nil {
			return PlanResult{}, err
		}
	}
	plan, err := flow.NormalizeQueryPlanWithVocabulary(query.Plan, time.Now(), vocabulary)
	if err != nil {
		return PlanResult{}, err
	}
	if plan.Cursor != "" {
		return PlanResult{}, errors.New("flow cursor must be resolved from its stored snapshot before execution")
	}
	if err := validatePlanCurrentProjections(ctx, query, plan); err != nil {
		return PlanResult{}, err
	}
	external, err := planExternalProjections(ctx, query, plan, budget.MemoryBytes/4)
	if err != nil {
		return PlanResult{}, err
	}

	target, err := c.route(ctx, query.TenantID)
	if err != nil {
		return PlanResult{}, err
	}
	lane, err := c.readLane(target, query.TenantID)
	if err != nil {
		return PlanResult{}, err
	}
	if !lane.Reader {
		return PlanResult{}, chclient.ErrReaderRequired
	}
	names, err := explorerInterfaceNames(ctx, c.explorerInterfaces, query.TenantID, plan, budget)
	if err != nil {
		return PlanResult{}, err
	}
	source, err := c.planSourceFor(ctx, target, lane, query.TenantID, plan)
	if err != nil {
		return PlanResult{}, err
	}
	read := planSteadyRead{target: target, lane: lane, budget: budget, plan: plan, names: names, query: query, external: external}
	result, err := c.planSteadyAnswer(ctx, read, source.table)
	if err != nil {
		return PlanResult{}, err
	}
	// Retention may advance while the raw query runs. Re-check before exposing
	// its answer, and retry from retained inputs within the original deadline.
	// An explicit raw override refuses rather than silently losing old rows.
	if source.kind == "raw" {
		current, err := c.planSourceFor(ctx, target, lane, query.TenantID, plan)
		if err != nil {
			return PlanResult{}, err
		}
		if current.kind != source.kind {
			retries := result.SnapshotRetries
			result, err = c.planSteadyAnswer(ctx, read, current.table)
			if err != nil {
				return PlanResult{}, err
			}
			result.SnapshotRetries += retries
			source = current
		}
	}
	result.Source = source.kind
	result.Coverage = source.coverage
	if query.Tags != nil {
		fields, err := vocabulary.Fields()
		if err != nil {
			return PlanResult{}, err
		}
		for _, field := range fields {
			if field.Derived == "tenant_tag" {
				result.Coverage.Fields = append(result.Coverage.Fields, field.Name)
			}
		}
	}
	if err := captureResultTagIdentity(&result, query, vocabulary); err != nil {
		return PlanResult{}, err
	}
	if source.coverage != nil {
		result.ResolutionSeconds = source.coverage.ResolutionSeconds
	}
	if query.SelectedGroups != nil {
		selected, err := normalizePlanGroupsWithVocabulary(query.SelectedGroups, plan, vocabulary)
		if err != nil {
			return PlanResult{}, err
		}
		ranks := map[string]int{}
		for i, tuple := range selected {
			encoded, _ := json.Marshal(tuple)
			ranks[string(encoded)] = i
		}
		key := func(row PlanRow) string {
			tuple := make([]string, len(plan.GroupBy))
			for i, field := range plan.GroupBy {
				tuple[i] = row.Group[field]
			}
			encoded, _ := json.Marshal(tuple)
			return string(encoded)
		}
		sort.Slice(result.Rows, func(i, j int) bool { return ranks[key(result.Rows[i])] < ranks[key(result.Rows[j])] })
	}
	if query.SelectedColumns != nil {
		selected, err := normalizePlanColumnsWithVocabulary(query.SelectedColumns, plan, vocabulary)
		if err != nil {
			return PlanResult{}, err
		}
		ranks := map[string]int{}
		for i, tuple := range selected {
			encoded, _ := json.Marshal(tuple)
			ranks[string(encoded)] = i
		}
		key := func(row PlanRow) string {
			tuple := make([]string, len(plan.MatrixWith))
			for i, name := range plan.MatrixWith {
				tuple[i] = row.Group[name]
			}
			encoded, _ := json.Marshal(tuple)
			return string(encoded)
		}
		sort.Slice(result.MatrixColumns, func(i, j int) bool { return ranks[key(result.MatrixColumns[i])] < ranks[key(result.MatrixColumns[j])] })
	}
	for _, selection := range []struct {
		rows     []PlanRow
		fields   []string
		selected [][]string
	}{{result.ChartRows, plan.GroupBy, query.SelectedChartGroups}, {result.MatrixRows, plan.GroupBy, query.SelectedMatrixRows}} {
		if selection.selected == nil {
			continue
		}
		ranks := map[string]int{}
		for i, tuple := range selection.selected {
			encoded, _ := json.Marshal(tuple)
			ranks[string(encoded)] = i
		}
		key := func(row PlanRow) string {
			tuple := make([]string, len(selection.fields))
			for i, name := range selection.fields {
				tuple[i] = row.Group[name]
			}
			encoded, _ := json.Marshal(tuple)
			return string(encoded)
		}
		sort.Slice(selection.rows, func(i, j int) bool { return ranks[key(selection.rows[i])] < ranks[key(selection.rows[j])] })
	}
	if err := captureResultCurrentProjections(ctx, &result, query); err != nil {
		return PlanResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return PlanResult{}, err
	}
	return result, nil
}

// ErrPlanSnapshot reports that later arrivals kept being merged into the
// tenant's older stored parts under every read of an answer, so no whole
// answer was assembled.
var ErrPlanSnapshot = errors.New("flow input changed under every read of the answer")

// errPlanInputMoved marks one read whose outputs did not all see the same
// stored input. It is the only condition that reads an answer again.
var errPlanInputMoved = errors.New("flow input changed while the answer was read")

// PlanSnapshotAttempts bounds the reads of one answer.
const PlanSnapshotAttempts = 4

type planSteadyRead struct {
	target   Target
	lane     chclient.ReadLane
	budget   ExplorerBudget
	plan     flow.QueryPlan
	names    map[string]map[uint32]string
	query    PlanQuery
	external []explorerExternalData
}

// planPart is one stored part: its partition and the insert blocks it spans.
type planPart struct {
	partition string
	first     int64
	last      int64
}

// planSteadyAnswer reads one answer from one moment of the tenant's input.
// The stored parts are listed, every read in the statement is held under
// their insert marks (planMarkedSQL), and the statement's own closing list
// shows whether a later arrival was merged into an older part meanwhile. Only
// that reads the answer again, a bounded number of times and within the
// original deadline; every other failure is returned as it is.
func (c *ClickHouse) planSteadyAnswer(ctx context.Context, read planSteadyRead, table string) (PlanResult, error) {
	tenant := read.query.TenantID
	for attempt := range PlanSnapshotAttempts {
		listed, err := c.planInputs(ctx, read, table)
		if err != nil {
			return PlanResult{}, err
		}
		marks := planMarks(listed)
		sql, params, err := planSQLForMarks(marks, read.budget, read.plan, table, read.names, tenant,
			read.query.Tags, read.query.Roles, read.query.Routing, read.query.Kubernetes, read.query.SelectedGroups, read.query.SelectedColumns, read.query.SelectedChartGroups, read.query.SelectedMatrixRows)
		if err != nil {
			return PlanResult{}, err
		}
		params["tenant"] = tenant
		if sql, err = c.planOnce(ctx, read.target, tenant, table, read.plan, read.query.Tags, true, sql); err != nil {
			return PlanResult{}, err
		}
		rows, err := c.explorerQueryRows(ctx, read.target, read.lane, tenant, sql, params, read.external...)
		if err != nil {
			return PlanResult{}, err
		}
		result, err := decodeSteadyPlanRows(read.plan, rows, listed, marks)
		if err == nil {
			result.SnapshotRetries = attempt
			return result, nil
		}
		if !errors.Is(err, errPlanInputMoved) {
			return PlanResult{}, err
		}
		select {
		case <-ctx.Done():
			return PlanResult{}, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 20 * time.Millisecond):
		}
	}
	return PlanResult{}, ErrPlanSnapshot
}

// planInputs lists, through the tenant-bound reader, the stored parts that
// hold the tenant's rows in the plan window.
func (c *ClickHouse) planInputs(ctx context.Context, read planSteadyRead, table string) ([]planPart, error) {
	if !explorerTablePattern.MatchString(table) {
		return nil, errors.New("invalid flow query table")
	}
	settings, err := read.budget.settings()
	if err != nil {
		return nil, err
	}
	params := chParams{"tenant": read.query.TenantID, "from": read.plan.From.Format("2006-01-02 15:04:05.999999999"), "to": read.plan.To.Format("2006-01-02 15:04:05.999999999")}
	rows, err := c.explorerQueryRows(ctx, read.target, read.lane, read.query.TenantID, planInputsListSQL(table, settings), params)
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 {
		return nil, errors.New("invalid flow input list")
	}
	return decodePlanParts(rows[0]["g"])
}

// decodePlanParts reads "<partition> <partition>_<first>_<last>_<level>[_<mutation>]".
// A name outside that shape is refused: its blocks cannot be placed.
func decodePlanParts(raw any) ([]planPart, error) {
	values, ok := raw.([]any)
	if !ok || len(values) > planIntermediateLimit {
		return nil, errors.New("invalid flow input list")
	}
	parts := make([]planPart, 0, len(values))
	for _, value := range values {
		partition, name, ok := strings.Cut(chToString(value), " ")
		blocks, found := strings.CutPrefix(name, partition+"_")
		fields := strings.Split(blocks, "_")
		if !ok || !found || partition == "" || len(fields) < 3 || len(fields) > 4 {
			return nil, errors.New("invalid flow input part")
		}
		first, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || first < 0 {
			return nil, errors.New("invalid flow input part")
		}
		last, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || last < first {
			return nil, errors.New("invalid flow input part")
		}
		parts = append(parts, planPart{partition: partition, first: first, last: last})
	}
	return parts, nil
}

// planMarks is the highest listed insert block of each partition.
func planMarks(listed []planPart) map[string]int64 {
	marks := make(map[string]int64, len(listed))
	for _, part := range listed {
		if mark, ok := marks[part.partition]; !ok || part.last > mark {
			marks[part.partition] = part.last
		}
	}
	return marks
}

// planInputsHeld reports whether the parts the statement could read are still
// only the listed rows. A part that begins after its partition's mark was
// skipped by every read. A part that begins under the mark was read: it must
// end under it too, or a later arrival was merged in; and it must cover a
// listed part, or its block was allocated before the list and stored after.
func planInputsHeld(listed, closing []planPart, marks map[string]int64) bool {
	for _, part := range closing {
		mark, ok := marks[part.partition]
		if !ok || part.first > mark {
			continue
		}
		covers := false
		for _, known := range listed {
			if known.partition == part.partition && known.first >= part.first && known.last <= part.last {
				covers = true
				break
			}
		}
		if part.last > mark || !covers {
			return false
		}
	}
	return true
}

// decodeSteadyPlanRows takes the closing input list off a response and decodes
// the outputs before it only when the input they read was the listed one.
func decodeSteadyPlanRows(plan flow.QueryPlan, input []map[string]any, listed []planPart, marks map[string]int64) (PlanResult, error) {
	var closing []planPart
	seen := false
	outputs := make([]map[string]any, 0, len(input))
	for _, raw := range input {
		if chToString(raw["kind"]) != planInputsKind {
			outputs = append(outputs, raw)
			continue
		}
		if seen {
			return PlanResult{}, errors.New("duplicate flow input list")
		}
		parts, err := decodePlanParts(raw["g"])
		if err != nil {
			return PlanResult{}, err
		}
		closing, seen = parts, true
	}
	if !seen {
		return PlanResult{}, errors.New("missing flow input list")
	}
	if !planInputsHeld(listed, closing, marks) {
		return PlanResult{}, errPlanInputMoved
	}
	return decodePlanRows(plan, outputs)
}

// Bind external metadata under the same tenant and cost envelope as the
// records. The plan grammar cannot select raw joins or external table names.
func planExternalProjections(ctx context.Context, query PlanQuery, plan flow.QueryPlan, available int64) ([]explorerExternalData, error) {
	var external []explorerExternalData
	var err error
	if query.Tags != nil {
		external, err = query.Tags.externalData(ctx, query.TenantID, plan, available)
		if err != nil {
			return nil, err
		}
	}
	if planUsesInterfaceRoles(plan) {
		remaining := available
		for _, table := range external {
			remaining -= int64(len(table.rows))
		}
		roles, err := query.Roles.externalRows(ctx, query.TenantID, remaining)
		if err != nil {
			return nil, err
		}
		external = append(external, explorerExternalData{kind: externalInterfaceRoles, rows: roles})
	}
	if planUsesRouting(plan) {
		remaining := available
		for _, table := range external {
			remaining -= int64(len(table.rows))
		}
		data, err := query.Routing.externalData(ctx, query.TenantID, remaining)
		if err != nil {
			return nil, err
		}
		external = append(external, data...)
	}
	if flow.PlanUsesKubernetes(plan) {
		if _, err := query.Kubernetes.Digest(ctx, query.TenantID); err != nil {
			return nil, err
		}
		remaining := available
		for _, table := range external {
			remaining -= int64(len(table.rows))
		}
		if int64(len(query.Kubernetes.wire)) > remaining {
			return nil, ErrExplorerBudget
		}
		external = append(external, explorerExternalData{kind: externalKubernetesCaptures, rows: query.Kubernetes.wire})
	}

	return external, ctx.Err()
}

func decodePlanRows(plan flow.QueryPlan, input []map[string]any) (PlanResult, error) {
	result := PlanResult{Query: plan, Source: "raw", Rows: []PlanRow{}, Series: []PlanPoint{}, OtherSeries: []PlanPoint{}, TotalSeries: []PlanPoint{}, Matrix: []PlanMatrixCell{}, Totals: map[string]string{}}
	for _, metric := range plan.Metrics {
		result.Totals[planMetricKey(metric)] = "0"
	}
	if len(input) > planIntermediateLimit {
		return PlanResult{}, ErrExplorerBudget
	}

	countsSeen := false
	totalBuckets := map[int64]bool{}
	var metadataCount int
	for _, raw := range input {
		metrics, err := decodePlanMetrics(plan, raw["metrics"])
		if err != nil {
			return PlanResult{}, err
		}
		other, columnOther := chToUint64(raw["o"]) == 1, chToUint64(raw["p"]) == 1
		switch chToString(raw["kind"]) {
		case "counts":
			if countsSeen {
				return PlanResult{}, errors.New("duplicate flow count metadata")
			}
			count, oldest, err := decodePlanCountMetadata(plan, raw)
			if err != nil {
				return PlanResult{}, err
			}
			countsSeen, metadataCount, result.OldestInput = true, count, oldest

		case "detail":
			g, err := decodePlanGroup(raw["g"], plan.GroupBy, false)
			if err != nil {
				return PlanResult{}, err
			}
			count := chToUint64(raw["total_groups"])
			if count > planIntermediateLimit {
				return PlanResult{}, ErrExplorerBudget
			}
			if result.TotalGroups != 0 && result.TotalGroups != int(count) {
				return PlanResult{}, fmt.Errorf("inconsistent flow grouping count: %w", errPlanInputMoved)
			}
			result.TotalGroups = int(count)
			result.Rows = append(result.Rows, PlanRow{Group: g, Metrics: metrics})
		case "chart_detail", "matrix_row":
			g, err := decodePlanGroup(raw["g"], plan.GroupBy, false)
			if err != nil || other {
				return PlanResult{}, errors.New("invalid global flow grouping response")
			}
			row := PlanRow{Group: g, Metrics: metrics}
			if chToString(raw["kind"]) == "chart_detail" {
				if plan.View == "table" || plan.View == "matrix" || len(result.ChartRows) >= plan.SeriesDepth {
					return PlanResult{}, errors.New("invalid global chart population")
				}
				result.ChartRows = append(result.ChartRows, row)
			} else {
				if plan.View != "matrix" || len(result.MatrixRows) >= plan.MatrixDepth {
					return PlanResult{}, errors.New("invalid matrix row population")
				}
				result.MatrixRows = append(result.MatrixRows, row)
			}
		case "other":
			if result.Other != nil || !other {
				return PlanResult{}, errors.New("invalid Other response")
			}
			result.Other = &PlanRow{Group: map[string]string{}, Other: true, Metrics: metrics}
		case "chart_other":
			if result.ChartOther != nil || !other || plan.View == "table" || plan.View == "matrix" {
				return PlanResult{}, errors.New("invalid chart Other response")
			}
			result.ChartOther = &PlanRow{Group: map[string]string{}, Other: true, Metrics: metrics}
		case "totals":
			result.Totals = metrics
		case "matrix_column":
			g, err := decodePlanGroup(raw["g"], plan.MatrixWith, false)
			if err != nil || plan.View != "matrix" || len(result.MatrixColumns) >= plan.MatrixDepth {
				return PlanResult{}, errors.New("invalid flow matrix column response")
			}
			result.MatrixColumns = append(result.MatrixColumns, PlanRow{Group: g, Metrics: metrics})
		case "point", "total_point":
			if err := appendDecodedPlanPoint(plan, raw, metrics, &result, totalBuckets); err != nil {
				return PlanResult{}, err
			}
		case "matrix":
			g, err := decodePlanGroup(raw["g"], plan.GroupBy, other)
			if err != nil {
				return PlanResult{}, err
			}
			column, err := decodePlanGroup(raw["c"], plan.MatrixWith, columnOther)
			if err != nil {
				return PlanResult{}, err
			}
			result.Matrix = append(result.Matrix, PlanMatrixCell{Row: g, Column: column, RowOther: other, ColumnOther: columnOther, Metrics: metrics})
		default:
			return PlanResult{}, errors.New("invalid flow response kind")
		}
	}
	if !countsSeen {
		return PlanResult{}, errors.New("missing flow count metadata")
	}
	// The insert marks already hold every read to the listed input; this older
	// cross-check of two outputs stays as a second witness of the same condition.
	if result.TotalGroups != 0 && result.TotalGroups != metadataCount {
		return PlanResult{}, fmt.Errorf("inconsistent flow count metadata: %w", errPlanInputMoved)
	}
	result.TotalGroups = metadataCount
	if result.TotalGroups == 0 && len(result.TotalSeries) != 0 {
		return PlanResult{}, errors.New("total flow buckets without matching input")
	}
	if len(result.Rows) > plan.RowLimit {
		return PlanResult{}, ErrExplorerBudget
	}
	result.DetailLimited = result.Other != nil || result.TotalGroups > plan.RowLimit
	sortDecodedPlanResult(plan, &result)
	return result, nil
}

func decodePlanCountMetadata(plan flow.QueryPlan, raw map[string]any) (int, time.Time, error) {
	count := chToUint64(raw["total_groups"])
	if count > planIntermediateLimit {
		return 0, time.Time{}, ErrExplorerBudget
	}
	var oldestInput time.Time
	oldest := chToString(raw["oldest_input"])
	if oldest != "" {
		oldestInput = chParseTime(oldest)
		if oldestInput.IsZero() || oldestInput.Before(plan.From) || !oldestInput.Before(plan.To) || count == 0 {
			return 0, time.Time{}, errors.New("invalid flow input-retention metadata")
		}
	} else if count != 0 {
		return 0, time.Time{}, errors.New("missing flow input-retention metadata")
	}
	return int(count), oldestInput, nil
}

func decodePlanGroup(raw any, fields []string, other bool) (map[string]string, error) {
	tuple, ok := raw.([]any)
	if !ok {
		return nil, errors.New("invalid flow grouping response")
	}
	out := map[string]string{}
	if other {
		if len(tuple) != 0 {
			return nil, errors.New("invalid structural Other grouping")
		}
		return out, nil
	}
	if len(tuple) != len(fields) {
		return nil, errors.New("invalid flow grouping width")
	}
	for i, name := range fields {
		value, ok := tuple[i].(string)
		if !ok {
			return nil, errors.New("invalid flow grouping value")
		}
		field, _ := flow.LookupQueryField(name)
		if field.Type == flow.QueryTimestamp {
			parsed, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return nil, errors.New("invalid flow grouping timestamp")
			}
			value = parsed.UTC().Format(time.RFC3339Nano)
		}
		out[name] = value
	}
	return out, nil
}

func decodePlanMetrics(plan flow.QueryPlan, raw any) (map[string]string, error) {
	values, ok := raw.([]any)
	if !ok || len(values) != len(plan.Metrics) {
		return nil, errors.New("invalid flow metric response width")
	}
	metrics := map[string]string{}
	for i, metric := range plan.Metrics {
		value, ok := values[i].(string)
		if !ok || len(value) > 256 {
			return nil, errors.New("invalid flow metric response")
		}
		number, ok := new(big.Rat).SetString(value)
		if !ok || number.Sign() < 0 {
			return nil, errors.New("invalid flow metric response")
		}
		metrics[planMetricKey(metric)] = planMetricString(number)
	}
	return metrics, nil
}

func appendDecodedPlanPoint(plan flow.QueryPlan, raw map[string]any, metrics map[string]string, result *PlanResult, totalBuckets map[int64]bool) error {
	other := chToUint64(raw["o"]) == 1
	isTotal := chToString(raw["kind"]) == "total_point"
	if plan.View == "table" || (!isTotal && plan.View == "matrix") {
		return errors.New("unexpected flow bucket for view")
	}
	fields := plan.GroupBy
	if isTotal {
		fields = nil
		if !planZeroFlag(raw["o"]) || !planZeroFlag(raw["p"]) {
			return errors.New("invalid total flow bucket flags")
		}
		if _, err := decodePlanGroup(raw["c"], nil, false); err != nil {
			return err
		}
	}
	g, err := decodePlanGroup(raw["g"], fields, other)
	if err != nil {
		return err
	}
	index, err := strconv.ParseInt(chToString(raw["bi"]), 10, 64)
	if err != nil || index < 0 {
		return errors.New("invalid flow bucket")
	}
	width := time.Duration(plan.BucketSeconds) * time.Second
	if index > int64((plan.To.Sub(plan.From)-1)/width) {
		return errors.New("flow bucket outside query range")
	}
	start, duration := planBucketBounds(plan, index)
	actual, err := strconv.ParseInt(chToString(raw["duration"]), 10, 64)
	if err != nil || actual != int64(duration) {
		return errors.New("invalid flow bucket duration")
	}
	for _, metric := range plan.Metrics {
		if metric.Role == "additional" {
			delete(metrics, planMetricKey(metric))
		}
	}
	point := PlanPoint{Group: g, Other: other, TS: start, DurationSeconds: new(big.Rat).SetFrac(big.NewInt(int64(duration)), big.NewInt(int64(time.Second))).FloatString(9), Metrics: metrics}
	switch {
	case isTotal:
		if totalBuckets[index] {
			return errors.New("duplicate total flow bucket")
		}
		totalBuckets[index] = true
		result.TotalSeries = append(result.TotalSeries, point)
	case other:
		result.OtherSeries = append(result.OtherSeries, point)
	default:
		result.Series = append(result.Series, point)
	}
	return nil
}

func sortDecodedPlanResult(plan flow.QueryPlan, result *PlanResult) {
	primary := planPrimary(plan)
	tupleKey := func(group map[string]string, fields []string) string {
		tuple := make([]string, len(fields))
		for i, field := range fields {
			tuple[i] = group[field]
		}
		encoded, _ := json.Marshal(tuple)
		return string(encoded)
	}
	sortRows := func(rows []PlanRow, fields []string) {
		sort.Slice(rows, func(i, j int) bool {
			a, _ := new(big.Rat).SetString(rows[i].Metrics[primary])
			b, _ := new(big.Rat).SetString(rows[j].Metrics[primary])
			if cmp := a.Cmp(b); cmp != 0 {
				return cmp > 0
			}
			return tupleKey(rows[i].Group, fields) < tupleKey(rows[j].Group, fields)
		})
	}
	sortRows(result.Rows, plan.GroupBy)
	sortRows(result.ChartRows, plan.GroupBy)
	sortRows(result.MatrixRows, plan.GroupBy)
	sortRows(result.MatrixColumns, plan.MatrixWith)
	sortPlanPoints(result.Series)
	sortPlanPoints(result.OtherSeries)
	sortPlanPoints(result.TotalSeries)
	matrixKey := func(cell PlanMatrixCell) string {
		row, column := "", ""
		if !cell.RowOther {
			row = tupleKey(cell.Row, plan.GroupBy)
		}
		if !cell.ColumnOther {
			column = tupleKey(cell.Column, plan.MatrixWith)
		}
		encoded, _ := json.Marshal([]any{row, column, cell.RowOther, cell.ColumnOther})
		return string(encoded)
	}
	sort.Slice(result.Matrix, func(i, j int) bool { return matrixKey(result.Matrix[i]) < matrixKey(result.Matrix[j]) })
}

// The ClickHouse JSON reader preserves UInt8 flags as json.Number. Accept
// only an exact zero (or its quoted representation), never a failed numeric
// coercion that silently turns malformed data into a total bucket.
func planZeroFlag(value any) bool {
	switch number := value.(type) {
	case json.Number:
		return number.String() == "0"
	case string:
		return number == "0"
	default:
		return false
	}
}

var _ PlanStore = (*ClickHouse)(nil)
