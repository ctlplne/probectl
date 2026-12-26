// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/flow"
)

// Routers in a row along the way each report the traffic that passes them. A total that adds their reports up is
// too high by as many times as there are routers on the way: a line of 20 Mbps showed 28. So a total counts the
// traffic between two addresses at one of these routers, the one that reported most of it in the window. Another
// one counts where that one has nothing to say, such as after the way has changed.
//
// Two routers that share the load must be added up. What tells the two cases apart is in the reports: routers in a
// row name the same connections, routers that share the load name different ones.

// reporter is who reported a flow: a router, through one collector. A router that reports to two collectors is
// counted once, too.
type reporter struct{ exporter, agent string }

func reporterOf(r *Row) reporter { return reporter{r.Exporter, r.AgentID} }

func (r reporter) compare(o reporter) int {
	return cmp.Or(strings.Compare(r.exporter, o.exporter), strings.Compare(r.agent, o.agent))
}

// inARow holds the pairs of reporters that name the same connections, each in both orders.
type inARow map[[2]reporter]bool

// Of the bytes between addresses that both reporters name, at least one in onceShare has to belong to connections
// that both name. Routers in a row come close to all of them. Sampling lowers it, as each router then picks its own
// packets, and routers that share the load come close to none.
const onceShare = 4

// onceStep is the time in which a router either has something to say or leaves the word to the next one. A record
// covers a minute as a rule, so steps of ten minutes do not mistake its edges for silence.
func onceStep(window time.Duration) time.Duration {
	return max(10*time.Minute, (window / 24).Truncate(time.Minute))
}

type (
	addressPair struct{ src, dst string }
	connection  struct {
		addressPair
		srcPort, dstPort uint16
		transport        string
	}
)

// namesConnection says whether a record tells one connection from another. Some routers add up what they report, and
// leave out the addresses or the ports. Two such records may look alike and be about different traffic.
func namesConnection(r *Row) bool {
	if !namesPair(r) || r.Transport == "" || r.Transport == "0" {
		return false
	}
	return r.SrcPort != 0 || r.DstPort != 0 || !slices.Contains(onceTransportsWithPorts, r.Transport)
}

func namesPair(r *Row) bool { return r.SrcAddr != "" && r.DstAddr != "" }

// TCP, UDP, SCTP, DCCP and UDP-Lite have ports.
var onceTransportsWithPorts = []string{"tcp", "udp", "132", "33", "136"}

// routersInARow finds the reporters that name the same connections.
func routersInARow(rows []Row) inARow {
	pairs, connections := map[addressPair]map[reporter]uint64{}, map[connection]map[reporter]uint64{}
	for i := range rows {
		r := &rows[i]
		if r.Exporter == "" || !namesConnection(r) {
			continue
		}
		pair, who := addressPair{r.SrcAddr, r.DstAddr}, reporterOf(r)
		if pairs[pair] == nil {
			pairs[pair] = map[reporter]uint64{}
		}
		pairs[pair][who] += r.BytesScaled
		c := connection{pair, r.SrcPort, r.DstPort, r.Transport}
		if connections[c] == nil {
			connections[c] = map[reporter]uint64{}
		}
		connections[c][who] += r.BytesScaled
	}
	common, shared := map[[2]reporter]uint64{}, map[[2]reporter]uint64{}
	addCommon(common, pairs)
	addCommon(shared, connections)
	row := inARow{}
	for two, bytes := range common {
		if bytes != 0 && shared[two]*onceShare >= bytes {
			row[two], row[[2]reporter{two[1], two[0]}] = true, true
		}
	}
	return row
}

// addCommon adds, for each two reporters, what both of them have in one group.
func addCommon[K comparable](sum map[[2]reporter]uint64, groups map[K]map[reporter]uint64) {
	for _, reported := range groups {
		if len(reported) < 2 {
			continue
		}
		who := make([]reporter, 0, len(reported))
		for r := range reported {
			who = append(who, r)
		}
		slices.SortFunc(who, reporter.compare)
		for i, a := range who {
			for _, b := range who[i+1:] {
				sum[[2]reporter{a, b}] += min(reported[a], reported[b])
			}
		}
	}
}

// seenElsewhere marks the rows that another router in the same row has reported already.
func seenElsewhere(rows []Row, row inARow, step time.Duration) []bool {
	again := make([]bool, len(rows))
	if len(row) == 0 {
		return again
	}
	type report struct {
		bytes uint64
		steps map[int64]bool
	}
	stepOf := func(r *Row) int64 { return r.TS.Unix() / int64(step/time.Second) }
	pairs := map[addressPair]map[reporter]*report{}
	for i := range rows {
		r := &rows[i]
		if !namesPair(r) {
			continue
		}
		pair := addressPair{r.SrcAddr, r.DstAddr}
		if pairs[pair] == nil {
			pairs[pair] = map[reporter]*report{}
		}
		said := pairs[pair][reporterOf(r)]
		if said == nil {
			said = &report{steps: map[int64]bool{}}
			pairs[pair][reporterOf(r)] = said
		}
		said.bytes += r.BytesScaled
		said.steps[stepOf(r)] = true
	}
	for i := range rows {
		r := &rows[i]
		me := reporterOf(r)
		reported := pairs[addressPair{r.SrcAddr, r.DstAddr}]
		for other, said := range reported {
			ahead := cmp.Or(cmp.Compare(said.bytes, reported[me].bytes), other.compare(me)) > 0
			if ahead && said.steps[stepOf(r)] && row[[2]reporter{me, other}] {
				again[i] = true
				break
			}
		}
	}
	return again
}

// within keeps the pairs of reporters for which keep is true.
func (row inARow) within(keep func(a, b reporter) bool) inARow {
	kept := inARow{}
	for two := range row {
		if keep(two[0], two[1]) {
			kept[two] = true
		}
	}
	return kept
}

// once says between which routers a question has to choose. Somebody who asks what each router reported, or what one
// of them did, gets just that. A site is asked for what passed it, so only its own routers compete.
func (q *TopQuery) once(row inARow) inARow {
	switch {
	case q.asksRouters():
		return nil
	case q.By != BySite:
		return row
	}
	return row.within(func(a, b reporter) bool { return q.siteOf(a.exporter) == q.siteOf(b.exporter) })
}

func (q *TopQuery) asksRouters() bool {
	return q.By == ByExporter || slices.ContainsFunc(q.Filters, func(f Filter) bool { return f.Field == FilterExporter })
}

// ---- the same in ClickHouse -------------------------------------------------

// A large network has millions of address pairs, and a list kept for each of them costs a hundred times what the
// plain sum does. So everything here is a number: a pair, a connection and a reporter are hashes, the steps of a
// window are the bits of one word, and a reporter meets the others of its pair in one ordered pass.
const (
	onceNamesPairSQL  = "src_addr!='' AND dst_addr!=''"
	oncePairSQL       = "cityHash64(src_addr,dst_addr)"
	onceConnectionSQL = "cityHash64(src_addr,dst_addr,src_port,dst_port,transport)"
	onceReporterSQL   = "cityHash64(exporter,agent_id)"
	// So many others of a pair a reporter is compared with, at most.
	onceOthers = 7
	// Of more rows than this, the question which routers stand in a row looks at every nth connection.
	onceSample = 1_000_000
	// How many groups a question may have is not a limit for how many pairs of addresses there are.
	onceOwnLimits = " SETTINGS max_rows_to_group_by=0,max_bytes_before_external_group_by=400000000"
	// What does not fit into this many bytes goes to the disk.
	onceSettings = " SETTINGS max_bytes_before_external_group_by=400000000,max_bytes_before_external_sort=400000000"
)

var onceNamesConnectionSQL = onceNamesPairSQL + " AND transport NOT IN ('','0') AND (src_port!=0 OR dst_port!=0 OR transport NOT IN ('" +
	strings.Join(onceTransportsWithPorts, "','") + "'))"

// each writes text for each of the others of a reporter, with # for its number.
func (r *routersSeen) each(text string) string {
	each := make([]string, min(onceOthers, max(1, len(r.who)-1)))
	for i := range each {
		each[i] = strings.ReplaceAll(text, "#", strconv.Itoa(i+1))
	}
	return strings.Join(each, ",")
}

// inARowSQL asks which reporters name the same connections among the rows of where.
func (r *routersSeen) inARowSQL(table, where string, nth uint64) string {
	if nth > 1 {
		where += fmt.Sprintf(" AND %s%%%d=0", onceConnectionSQL, nth)
	}
	both := func(group, shared, common string) string {
		return "SELECT least(w,o.1) AS a,greatest(w,o.1) AS b," + shared + " AS s," + common + " AS c FROM (" +
			"SELECT w,x," + r.each("lagInFrame(w,#,toUInt64(0)) OVER g AS w#,lagInFrame(x,#,toUInt64(0)) OVER g AS x#") +
			" FROM (SELECT any(" + group + ") AS k,any(" + onceReporterSQL + ") AS w,sum(bytes_scaled) AS x FROM " + table + " WHERE " + where +
			" AND exporter!='' AND " + onceNamesConnectionSQL + " GROUP BY cityHash64(" + group + "," + onceReporterSQL + ")) WINDOW g AS (PARTITION BY k ORDER BY w)" +
			") ARRAY JOIN [" + r.each("(w#,least(x,x#))") + "] AS o WHERE o.1!=0"
	}
	return "SELECT a,b,sum(s) AS shared,sum(c) AS common FROM (" + both(onceConnectionSQL, "o.2", "toUInt64(0)") + " UNION ALL " + both(oncePairSQL, "toUInt64(0)", "o.2") +
		fmt.Sprintf(") GROUP BY a,b HAVING common>0 AND shared*%d>=common ORDER BY a,b LIMIT %d", onceShare, onceRelations) + onceSettings
}

// onceRelations is how many pairs of routers in a row a question can take along.
const onceRelations = 2000

func onceStepSQL(step time.Duration) string {
	return fmt.Sprintf("toUInt8(intDiv(toUnixTimestamp(ts),%d)%%64)", int64(step/time.Second))
}

// onceSQL is 1 for a row that counts, and 0 for one that another router in the same row has reported already.
// where names the rows that the question reads.
func (r *routersSeen) onceSQL(row inARow, table, where string, step time.Duration) string {
	at := onceStepSQL(step)
	// Reporters have a number in the order of their names. It decides between two that reported the same.
	hashes, numbers, number := make([]string, len(r.who)), make([]string, len(r.who)), map[reporter]int{}
	for i, who := range r.who {
		number[who.reporter] = i + 1
		hashes[i], numbers[i] = strconv.FormatUint(who.hash, 10), strconv.Itoa(i+1)
	}
	related := make([]string, 0, len(row))
	for two := range row {
		related = append(related, fmt.Sprintf("(%d,%d)", number[two[0]], number[two[1]]))
	}
	slices.Sort(related)
	return "(cityHash64(" + oncePairSQL + "," + onceReporterSQL + "," + at + ") NOT IN (SELECT cityHash64(k,w,toUInt8(at)) FROM (" +
		"SELECT k,w,bitAnd(m," + r.anyOf("if((n,n#) IN ("+strings.Join(related, ",")+"),m#,toUInt64(0))") + ") AS again FROM (" +
		"SELECT k,w,n,m," + r.each("lagInFrame(n,#,toUInt16(0)) OVER g AS n#,lagInFrame(m,#,toUInt64(0)) OVER g AS m#") +
		" FROM (SELECT k,w,x,m,transform(w,[" + strings.Join(hashes, ",") + "],[" + strings.Join(numbers, ",") + "],0)::UInt16 AS n FROM (" +
		"SELECT any(" + oncePairSQL + ") AS k,any(" + onceReporterSQL + ") AS w,sum(bytes_scaled) AS x,groupBitOr(bitShiftLeft(toUInt64(1)," + at + ")) AS m FROM " +
		table + " WHERE " + where + " AND " + onceNamesPairSQL + " GROUP BY cityHash64(" + oncePairSQL + "," + onceReporterSQL + ")" + onceOwnLimits + ")) WINDOW g AS (PARTITION BY k ORDER BY x DESC,n DESC)" +
		")) ARRAY JOIN bitPositionsToArray(again) AS at WHERE again!=0))"
}

// anyOf joins the bits of one term for each of the others.
func (r *routersSeen) anyOf(term string) string {
	terms := strings.Split(r.each(term+"\x00"), "\x00")
	joined := terms[0]
	for _, next := range terms[1 : len(terms)-1] {
		joined = "bitOr(" + joined + "," + strings.TrimPrefix(next, ",") + ")"
	}
	return joined
}

// routersSeen is who reported in a window, and which of them name the same connections.
type routersSeen struct {
	who []hashedReporter // in the order of their names
	row inARow
	at  time.Time
}

type hashedReporter struct {
	reporter
	hash uint64
}

// rowsSeen keeps that for a minute, so that the table and the chart of a page, which are two questions, go by the
// same answer.
type rowsSeen struct {
	mu   sync.Mutex
	kept map[string]*routersSeen
}

const (
	rowsSeenFor  = time.Minute
	rowsSeenMost = 512
)

func (s *rowsSeen) get(key string, now time.Time) *routersSeen {
	s.mu.Lock()
	defer s.mu.Unlock()
	if seen := s.kept[key]; seen != nil && now.Sub(seen.at) < rowsSeenFor {
		return seen
	}
	return nil
}

func (s *rowsSeen) put(key string, seen *routersSeen) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kept == nil || len(s.kept) >= rowsSeenMost {
		s.kept = map[string]*routersSeen{}
	}
	s.kept[key] = seen
}

// routersIn finds who reported in the window, and which of them name the same connections.
func (c *ClickHouse) routersIn(ctx context.Context, t Target, tenant, table string, since, until time.Time) (*routersSeen, error) {
	now := time.Now()
	key := strings.Join([]string{tenant, t.BaseURL, table, since.Truncate(rowsSeenFor).UTC().String(), until.Truncate(rowsSeenFor).UTC().String()}, "\x00")
	if seen := c.rows.get(key, now); seen != nil {
		return seen, nil
	}
	params := chParams{"tenant": tenant, "since": chTimeParam(since), "until": chTimeParam(until)}
	who, err := c.queryScoped(ctx, t, tenant, "SELECT exporter,agent_id,"+onceReporterSQL+" AS w,count() AS n FROM "+table+" WHERE "+topWindowSQL+" AND exporter!='' GROUP BY exporter,agent_id", params)
	if err != nil {
		return nil, err
	}
	seen := &routersSeen{row: inARow{}, at: now}
	named, rows := map[uint64]reporter{}, uint64(0)
	for _, r := range who {
		one := hashedReporter{reporter{chToString(r["exporter"]), chToString(r["agent_id"])}, chToUint64(r["w"])}
		seen.who, named[one.hash] = append(seen.who, one), one.reporter
		rows += chToUint64(r["n"])
	}
	slices.SortFunc(seen.who, func(a, b hashedReporter) int { return a.compare(b.reporter) })
	if len(who) > 1 {
		found, err := c.queryScoped(ctx, t, tenant, seen.inARowSQL(table, topWindowSQL, rows/onceSample+1), params)
		if err != nil {
			return nil, err
		}
		for _, f := range found {
			a, b := named[chToUint64(f["a"])], named[chToUint64(f["b"])]
			seen.row[[2]reporter{a, b}], seen.row[[2]reporter{b, a}] = true, true
		}
	}
	c.rows.put(key, seen)
	return seen, nil
}

// counting says how a question adds up: which rows count, and between which routers it has to choose.
type counting struct {
	seen *routersSeen
	row  inARow
}

func (c *ClickHouse) countingFor(ctx context.Context, t Target, q *TopQuery, table string) (counting, error) {
	if q.asksRouters() {
		return counting{}, nil
	}
	seen, err := c.routersIn(ctx, t, q.TenantID, table, q.Now.Add(-q.Window), q.Now)
	if err != nil {
		return counting{}, err
	}
	return counting{seen, q.once(seen.row)}, nil
}

// counted returns the tenant's rows that fit the question, and which of them another router has reported already.
func (m *Memory) counted(q *TopQuery) ([]Row, []bool) {
	all := m.inWindow(q.TenantID, q.Now.Add(-q.Window), q.Now)
	var row inARow
	if !q.asksRouters() {
		row = q.once(routersInARow(all))
	}
	rows := slices.DeleteFunc(all, func(r Row) bool {
		_, _, ok := groupRow(r, q)
		return !ok || !matchesFilters(r, q)
	})
	return rows, seenElsewhere(rows, row, onceStep(q.Window))
}

// ---- the Explorer -----------------------------------------------------------

// planOnceMark stands in the input of an Explorer statement. Either the rule goes there, or it is taken out.
const planOnceMark = " AND 1/*once*/"

// What every router along the way says of a connection alike. All else, such as its interfaces, its next hop and its
// sampling, a router says of itself, and who asks for that gets what each router reported.
var alikeOnEveryRouter = map[string]bool{
	"src_addr": true, "dst_addr": true, "src_port": true, "dst_port": true, "transport": true, "net_type": true,
	"src_asn": true, "src_as_name": true, "src_country": true, "dst_asn": true, "dst_as_name": true, "dst_country": true,
	"src_service": true, "src_service_region": true, "src_service_provider": true, "src_service_status": true,
	"dst_service": true, "dst_service_region": true, "dst_service_provider": true, "dst_service_status": true,
}

func planAsksRouters(plan flow.QueryPlan, vocabulary flow.QueryVocabulary) bool {
	for _, names := range [][]string{plan.GroupBy, plan.MatrixWith, flow.QueryFilterFields(plan.Filter)} {
		for _, name := range names {
			if field, ok := vocabulary.Lookup(name); !ok || !alikeOnEveryRouter[field.Column] {
				return true
			}
		}
	}
	return false
}

// planOnce puts the rule into an Explorer statement.
func (c *ClickHouse) planOnce(ctx context.Context, t Target, tenant, table string, plan flow.QueryPlan, tags *TagQueryData, marked bool, statement string) (string, error) {
	var vocabulary flow.QueryVocabulary
	if tags != nil {
		var err error
		if vocabulary, err = tags.Vocabulary(tenant); err != nil {
			return "", err
		}
	}
	if planAsksRouters(plan, vocabulary) {
		return strings.ReplaceAll(statement, planOnceMark, ""), nil
	}
	seen, err := c.routersIn(ctx, t, tenant, table, plan.From, plan.To)
	if err != nil {
		return "", err
	}
	if len(seen.row) == 0 {
		return strings.ReplaceAll(statement, planOnceMark, ""), nil
	}
	rule := seen.onceSQL(seen.row, table, planWindowSQL(planEventTimeSQL(table), marked), onceStep(plan.To.Sub(plan.From)))
	return strings.ReplaceAll(statement, planOnceMark, " AND "+rule), nil
}

// planOnce takes out of the rows of an Explorer question those that another router has reported already.
func (m *Memory) planOnce(plan flow.QueryPlan, vocabulary flow.QueryVocabulary, entries []memoryRow) []memoryRow {
	if planAsksRouters(plan, vocabulary) {
		return entries
	}
	rows := make([]Row, len(entries))
	for i := range entries {
		rows[i] = entries[i].row
	}
	again := seenElsewhere(rows, routersInARow(rows), onceStep(plan.To.Sub(plan.From)))
	kept := entries[:0]
	for i, entry := range entries {
		if !again[i] {
			kept = append(kept, entry)
		}
	}
	return kept
}
