// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package flow_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// soakPlan is when what happens. A two-hour run has a burst of two minutes every
// twenty, a sample every minute, and compares its first and last 15 minutes.
type soakPlan struct {
	start, end               time.Time
	bursts                   []soakBurst
	window, interval, period time.Duration
}

func planSoak(start time.Time, length time.Duration) soakPlan {
	p := soakPlan{start: start, end: start.Add(length), window: length / 8, period: length / 6,
		interval: max(time.Second, (length / 120).Truncate(time.Second))}
	for at := start.Add(p.period / 2); at.Before(p.end); at = at.Add(p.period) {
		p.bursts = append(p.bursts, soakBurst{From: at, To: at.Add(p.period / 10)})
	}
	return p
}

func (p soakPlan) bursting(at time.Time) bool {
	return slices.ContainsFunc(p.bursts, func(b soakBurst) bool { return !at.Before(b.From) && at.Before(b.To) })
}

type soakRead struct {
	at time.Time
	ms float64
}

// soakLane is one tenant under load.
type soakLane struct {
	nativeLane
	steady, burst, tests int
	// size is the byte count of every flow of this tenant and of no other
	// tenant's, on the same addresses. A record in the wrong place shows by it.
	size        uint32
	sent, runs  atomic.Int64
	mu          sync.Mutex
	reads       []soakRead
	failedReads map[string]int
}

// export plays this tenant's router: NetFlow v5 at a steady rate, and at the
// burst rate while a burst lasts. No two records are alike.
func (lane *soakLane) export(ctx context.Context, plan *atomic.Pointer[soakPlan]) error {
	conn, err := net.Dial("udp", lane.listeners["NETFLOW"])
	if err != nil {
		return err
	}
	defer conn.Close()
	const tick, most = 100 * time.Millisecond, 30
	begun, owed := time.Now(), 0.0
	for ticker := time.NewTicker(tick); ; {
		select {
		case <-ctx.Done():
			ticker.Stop()
			return nil
		case now := <-ticker.C:
			rate := lane.steady
			if p := plan.Load(); p != nil && p.bursting(now) {
				rate = lane.burst
			}
			for owed += float64(rate) * tick.Seconds(); owed >= 1; {
				records := min(most, int(owed))
				if _, err := conn.Write(lane.netflow5(begun, now, records)); err != nil {
					return fmt.Errorf("%s: %w", lane.name, err)
				}
				lane.sent.Add(int64(records))
				owed -= float64(records)
			}
		}
	}
}

func (lane *soakLane) netflow5(begun, now time.Time, records int) []byte {
	be, first := binary.BigEndian, lane.sent.Load()
	uptime := uint32(now.Sub(begun)/time.Millisecond) + 600_000 //nolint:gosec // a soak is hours, not weeks
	packet := make([]byte, 24+48*records)
	be.PutUint16(packet[0:], 5)
	be.PutUint16(packet[2:], uint16(records)) //nolint:gosec // at most 30
	be.PutUint32(packet[4:], uptime)
	be.PutUint32(packet[8:], uint32(now.Unix()))        //nolint:gosec // NetFlow v5 has 32-bit seconds
	be.PutUint32(packet[12:], uint32(now.Nanosecond())) //nolint:gosec // below a billion
	be.PutUint32(packet[16:], uint32(first))            //nolint:gosec // a sequence number wraps
	for i := range records {
		n, record := first+int64(i), packet[24+48*i:]
		copy(record[0:4], []byte{10, 77, byte(n / 250 % 250), byte(n%250 + 1)})
		copy(record[4:8], []byte{192, 0, 2, byte(n%200 + 1)})
		be.PutUint32(record[16:], 10) // packets
		be.PutUint32(record[20:], lane.size)
		be.PutUint32(record[24:], uptime-uint32(n%900)-1) //nolint:gosec // below a second
		be.PutUint32(record[28:], uptime)
		be.PutUint16(record[32:], uint16(1024+n%60_000)) //nolint:gosec // below 65536
		be.PutUint16(record[34:], []uint16{443, 53, 80, 8443}[n%4])
		record[38] = 6
	}
	return packet
}

// startTests gives the tenant web tests and an agent that runs them against a
// page of ours, which counts every run.
func (lane *soakLane) startTests(t *testing.T, st *shipped.Stack, page string, interval time.Duration) string {
	t.Helper()
	config := "canaries:\n"
	for i := range lane.tests {
		var test struct{ ID string }
		target := fmt.Sprintf("%s/%s/%d", page, lane.name, i)
		lane.do(t, st, http.MethodPost, "/v1/tests", map[string]any{"name": fmt.Sprintf("Soak %s %d", lane.name, i), "type": "http",
			"target": target, "interval_seconds": int(interval.Seconds()), "enabled": true,
			"params": map[string]string{"allow_private_targets": "true"}}, &test, http.StatusCreated)
		config += fmt.Sprintf("  - test_id: %q\n    type: http\n    target: %q\n    interval: %s\n    timeout: 4s\n    params:\n      allow_private_targets: \"true\"\n",
			test.ID, target, interval)
	}
	name := "soak-" + lane.name
	st.StartAgent(t, st.EnrollAgent(t, lane.id, uuid.NewString(), name), name, []string{"http"}, config)
	return "agent-" + name
}

// soakQuestions are what an open console and a script ask, over the last five
// minutes at most, so that the answers hold as much at the end as at the start.
var soakQuestions = []struct{ method, path string }{
	{http.MethodGet, "/v1/flows/top?by=src&window=5m&limit=10"},
	{http.MethodGet, "/v1/results/latest"},
	{http.MethodPost, "/v1/explorer/query"},
	{http.MethodGet, "/v1/incidents?limit=50"},
	{http.MethodGet, "/v1/results/history?window=5m"},
	{http.MethodGet, "/v1/topology"},
	{http.MethodGet, "/v1/flows/capacity?window=5m"},
	{http.MethodGet, "/v1/agents"},
	{http.MethodGet, "/v1/tests"},
	{http.MethodGet, "/v1/alerts/active"},
}

func (lane *soakLane) ask(ctx context.Context, st *shipped.Stack, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		question := soakQuestions[i%len(soakQuestions)]
		var body io.Reader
		if question.method == http.MethodPost {
			now := time.Now().UTC()
			raw, _ := json.Marshal(map[string]any{"source": "flow", "flow": flow.QueryPlan{From: now.Add(-5 * time.Minute), To: now,
				GroupBy: []string{"dst_port"}, View: "line", RowLimit: 10, PageSize: 10, BucketSeconds: 60,
				Metrics: []flow.QueryMetric{{Measure: "bytes", Calculation: "total", Role: "primary"}}}})
			body = bytes.NewReader(raw)
		}
		began := time.Now()
		problem := lane.askOnce(ctx, st, question.method, question.path, body)
		if ctx.Err() != nil {
			return
		}
		lane.mu.Lock()
		lane.reads = append(lane.reads, soakRead{at: began, ms: float64(time.Since(began)) / float64(time.Millisecond)})
		if problem != "" {
			lane.failedReads[question.path+": "+problem]++
		}
		lane.mu.Unlock()
	}
}

func (lane *soakLane) askOnce(ctx context.Context, st *shipped.Stack, method, path string, body io.Reader) string {
	req, err := http.NewRequestWithContext(ctx, method, st.BaseURL+path, body)
	if err != nil {
		return err.Error()
	}
	req.Header.Set("Authorization", "Bearer "+lane.apiToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := st.Client().Do(req)
	if err != nil {
		return err.Error()
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err.Error()
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Sprintf("%d %.200s", resp.StatusCode, raw)
	}
	return ""
}

// TestSoakUnderLoad keeps one shipped control plane under load and then judges
// it: two busy tenants and a quiet one, each with its own router, collector and
// test agent, steady API and console reads, and bursts of ten times the traffic.
// `make soak` runs it for two hours (docs/scale-gate.md). Without PROBECTL_SOAK it
// takes a minute and judges only what a minute can show: that everything sent was
// stored once, for its own tenant, and that nothing failed on the way.
func TestSoakUnderLoad(t *testing.T) {
	length, err := time.ParseDuration(cmp.Or(os.Getenv("PROBECTL_SOAK"), "1m"))
	if err != nil || length < time.Minute {
		t.Fatalf("PROBECTL_SOAK=%q is not a duration of a minute or more", os.Getenv("PROBECTL_SOAK"))
	}
	random, err := crypto.Random(16)
	if err != nil {
		t.Fatal(err)
	}
	scrape := "soak-" + hex.EncodeToString(random)
	st := shipped.Start(t, shipped.Options{Name: "soak", TenantBand: 5, Env: map[string]string{"PROBECTL_METRICS_SCRAPE_TOKEN": scrape}})
	out := cmp.Or(os.Getenv("PROBECTL_SOAK_OUT"), st.Dir)
	if err := os.MkdirAll(out, 0o750); err != nil {
		t.Fatal(err)
	}

	lanes := []*soakLane{
		{nativeLane: nativeLane{name: "red"}, steady: 300, burst: 3000, tests: 8, size: 1001},
		{nativeLane: nativeLane{name: "blue"}, steady: 300, burst: 3000, tests: 8, size: 1003},
		{nativeLane: nativeLane{name: "quiet"}, steady: 5, burst: 5, tests: 1, size: 1007},
	}
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, lane := range lanes {
			if strings.HasPrefix(r.URL.Path, "/"+lane.name+"/") {
				lane.runs.Add(1)
			}
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(page.Close)
	operator, run := st.OnboardOperator(t, "root@msp-soak.example"), strconv.FormatInt(time.Now().UnixNano(), 36)
	begun := time.Now()
	var agents []string
	for _, lane := range lanes {
		lane.failedReads = map[string]int{}
		lane.provision(t, st, operator, run)
		agents = append(agents, lane.startTests(t, st, page.URL, 5*time.Second))
	}

	load, stop := context.WithCancel(t.Context())
	defer stop()
	var plan atomic.Pointer[soakPlan]
	var working sync.WaitGroup
	broken := make(chan error, len(lanes))
	for _, lane := range lanes {
		working.Go(func() {
			if err := lane.export(load, &plan); err != nil {
				broken <- err
			}
		})
		working.Go(func() { lane.ask(load, st, 2*time.Second) })
	}
	// Caches fill and connections open before anything is measured.
	soakRest(t, st, broken, min(5*time.Minute, length/6))
	p := planSoak(time.Now(), length)
	plan.Store(&p)
	pid := st.ControlPID()
	samples := recordSoak(t, st, scrape, filepath.Join(out, "soak.csv"), p, pid)
	for i := 0; time.Now().Before(p.end); i++ {
		readConsole(t, st, lanes[i%2], i)
		soakRest(t, st, broken, min(p.period/2, time.Until(p.end)))
	}
	stop()
	working.Wait()
	logged := soakErrors(t, st.Dir, out)
	for _, label := range agents {
		st.Stop(t, label)
	}

	checks := []soakCheck{{Name: "The control plane never restarted", Measured: fmt.Sprintf("process %d, then %d", pid, st.ControlPID()),
		Allowed: "one process", OK: pid != 0 && pid == st.ControlPID()}}
	checks = append(checks, soakStored(t, st, lanes, begun)...)
	checks = append(checks, soakAnswered(lanes), soakCheck{Name: "Errors in the logs of the control plane, collectors and agents",
		Measured: cmp.Or(strings.Join(logged, "; "), "none"), Allowed: "none", OK: len(logged) == 0})
	if os.Getenv("PROBECTL_SOAK") != "" {
		checks = append(checks, judgeSoakSignals(lanes, samples(), p)...)
	}
	report := fmt.Sprintf("%s under load, %d bursts, started %s\n\n%s", length, len(p.bursts), p.start.UTC().Format(time.RFC3339), soakReport(checks))
	t.Log("\n" + report)
	if err := os.WriteFile(filepath.Join(out, "verdict.md"), []byte(report), 0o600); err != nil {
		t.Error(err)
	}
	for _, check := range checks {
		if !check.OK {
			t.Errorf("%s: %s (allowed: %s)", check.Name, check.Measured, check.Allowed)
		}
	}
}

// soakRest waits, and ends the run early when the load or the control plane broke.
func soakRest(t *testing.T, st *shipped.Stack, broken <-chan error, length time.Duration) {
	t.Helper()
	for until := time.Now().Add(length); time.Now().Before(until); time.Sleep(time.Second) {
		if st.ControlPID() == 0 {
			t.Fatal("the control plane exited under load")
		}
		select {
		case err := <-broken:
			t.Fatal("the load generator stopped:", err)
		default:
		}
	}
}

// recordSoak runs scripts/soak.sh beside the load and returns its rows once it is done.
func recordSoak(t *testing.T, st *shipped.Stack, scrape, csvFile string, p soakPlan, pid int) func() []soakSample {
	t.Helper()
	token := filepath.Join(t.TempDir(), "scrape-token")
	if err := os.WriteFile(token, []byte(scrape), 0o600); err != nil {
		t.Fatal(err)
	}
	recorder := exec.Command("bash", "scripts/soak.sh")
	recorder.Dir = st.Root
	recorder.Env = append(os.Environ(), "DURATION="+strconv.Itoa(int(time.Until(p.end).Seconds()))+"s",
		"INTERVAL="+strconv.Itoa(int(p.interval.Seconds())), "TARGET="+st.BaseURL, "OUT="+csvFile, "CONTROL_PID="+strconv.Itoa(pid),
		"CLICKHOUSE_URL="+shipped.CHURL(), "METRICS_CA_FILE="+st.CAFile, "METRICS_TOKEN_FILE="+token)
	var said bytes.Buffer
	recorder.Stderr = &said
	if err := recorder.Start(); err != nil {
		t.Fatal(err)
	}
	return func() []soakSample {
		if err := recorder.Wait(); err != nil {
			t.Fatalf("scripts/soak.sh: %v\n%s", err, said.String())
		}
		file, err := os.Open(csvFile)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		rows, err := readSoakSamples(file)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
}

// readConsole opens a page of the console as a person would.
func readConsole(t *testing.T, st *shipped.Stack, lane *soakLane, i int) {
	t.Helper()
	page := []struct{ path, shows string }{{"/ui/planes/flow", "Top talkers"}, {"/ui/dashboards", "Active tests"}, {"/ui/targets", "Soak " + lane.name}}[i%3]
	t.Run(fmt.Sprintf("console-%d", i), func(t *testing.T) {
		testsupport.RenderUI(t, testsupport.RenderSpec{URL: st.BaseURL + page.path, CAFile: st.CAFile, TrustCertFiles: st.TrustCerts(),
			Cookies: []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: lane.cookie}}, Expect: []string{page.shows}, TimeoutMs: 90_000})
	})
}

// soakStored compares what each tenant sent with what is stored for it.
func soakStored(t *testing.T, st *shipped.Stack, lanes []*soakLane, begun time.Time) []soakCheck {
	t.Helper()
	var checks []soakCheck
	for _, lane := range lanes {
		plan := flow.QueryPlan{From: begun.Add(-time.Minute).UTC(), View: "table", RowLimit: 1, PageSize: 1, DataSeries: "raw",
			Metrics: []flow.QueryMetric{{Measure: "bytes", Calculation: "total", Role: "primary"}, {Measure: "flows", Calculation: "total", Role: "additional"}}}
		want, size := lane.sent.Load(), int64(lane.size)
		var flows, sum string
		settled(3*time.Minute, func() bool {
			plan.To = time.Now().UTC()
			totals := lane.query(t, st, plan).Totals
			flows, sum = totals["flows:total"], totals["bytes:total"]
			return flows == strconv.FormatInt(want, 10)
		})
		checks = append(checks, soakCheck{Name: "Flows of the " + lane.name + " tenant", Allowed: fmt.Sprintf("%d sent, %d bytes", want, want*size),
			Measured: flows + " stored, " + sum + " bytes", OK: want > 0 && flows == strconv.FormatInt(want, 10) && sum == strconv.FormatInt(want*size, 10)})

		// A run whose agent stopped while it waited for the page has no result.
		runs, stored := lane.runs.Load(), int64(0)
		settled(3*time.Minute, func() bool {
			stored = soakResults(t, lane.id, time.Since(begun)+time.Minute)
			return stored == runs
		})
		checks = append(checks, soakCheck{Name: "Test results of the " + lane.name + " tenant", Allowed: fmt.Sprintf("%d runs, less those cut off at the end (%d tests)", runs, lane.tests),
			Measured: fmt.Sprintf("%d stored", stored), OK: runs > 0 && stored <= runs && stored >= runs-int64(lane.tests)})
	}
	return append(checks, soakIsolation(t, lanes))
}

func settled(within time.Duration, done func() bool) {
	for until := time.Now().Add(within); !done() && time.Now().Before(until); {
		time.Sleep(2 * time.Second)
	}
}

// soakIsolation reads the store itself: every tenant used the same addresses, and
// only the size of a flow tells whose it was.
func soakIsolation(t *testing.T, lanes []*soakLane) soakCheck {
	t.Helper()
	check := soakCheck{Name: "Flows stored under another tenant", Allowed: "0"}
	owner, ids := map[string]string{}, []string{}
	for _, lane := range lanes {
		owner[strconv.FormatUint(uint64(lane.size), 10)] = lane.id
		ids = append(ids, "'"+lane.id+"'")
	}
	raw, err := shipped.CHQuery(shipped.CHURL(), "SELECT tenant_id, bytes, count() FROM probectl_flows FINAL WHERE tenant_id IN ("+
		strings.Join(ids, ",")+") GROUP BY tenant_id, bytes FORMAT TSV")
	if err != nil {
		t.Fatal(err)
	}
	rows, misplaced := 0, 0
	for line := range strings.Lines(raw) {
		cells := strings.Split(strings.TrimSpace(line), "\t")
		if len(cells) != 3 {
			t.Fatalf("unexpected row %q", line)
		}
		n, _ := strconv.Atoi(cells[2])
		rows++
		if owner[cells[1]] != cells[0] {
			misplaced += n
		}
	}
	check.Measured = fmt.Sprintf("%d, over %d pairs of tenant and size", misplaced, rows)
	check.OK = misplaced == 0 && rows == len(lanes)
	return check
}

// soakResults counts the test results stored for a tenant.
func soakResults(t *testing.T, tenant string, over time.Duration) int64 {
	t.Helper()
	query := fmt.Sprintf(`sum(count_over_time(probectl_probe_success{tenant_id=%q}[%ds]))`, tenant, int(over.Seconds()))
	resp, err := http.Get(os.Getenv("PROBECTL_PROM_URL") + "/api/v1/query?query=" + url.QueryEscape(query)) //nolint:noctx // a local test store
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var answer struct {
		Data struct {
			Result []struct{ Value [2]any }
		}
	}
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		t.Fatal(err)
	}
	if len(answer.Data.Result) == 0 {
		return 0
	}
	text, _ := answer.Data.Result[0].Value[1].(string)
	n, _ := strconv.ParseInt(text, 10, 64)
	return n
}

func soakAnswered(lanes []*soakLane) soakCheck {
	check, asked, failed := soakCheck{Name: "API questions answered", Allowed: "all"}, 0, []string{}
	for _, lane := range lanes {
		lane.mu.Lock()
		asked += len(lane.reads)
		for _, problem := range slices.Sorted(maps.Keys(lane.failedReads)) {
			failed = append(failed, fmt.Sprintf("%s: %d times %s", lane.name, lane.failedReads[problem], problem))
		}
		lane.mu.Unlock()
	}
	check.Measured = strings.Join(append([]string{fmt.Sprintf("%d asked", asked)}, failed...), "; ")
	check.OK = asked > 0 && len(failed) == 0
	return check
}

// soakErrors lists what the stack's processes logged as an error, once each, and
// keeps their logs beside the verdict.
func soakErrors(t *testing.T, dir, out string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.log"))
	if err != nil || len(files) == 0 {
		t.Fatal("the stack kept no logs", errors.Join(err))
	}
	seen := map[string]int{}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err == nil && out != dir {
			err = os.WriteFile(filepath.Join(out, filepath.Base(file)), raw, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
		for line := range bytes.Lines(raw) {
			var entry struct{ Level, Msg, Error string }
			if json.Unmarshal(line, &entry) == nil && entry.Level == "ERROR" {
				seen[filepath.Base(file)+": "+entry.Msg+" "+entry.Error]++
			}
		}
	}
	var found []string
	for _, message := range slices.Sorted(maps.Keys(seen)) {
		found = append(found, fmt.Sprintf("%d times %.300s", seen[message], message))
	}
	return found
}

func judgeSoakSignals(lanes []*soakLane, samples []soakSample, p soakPlan) []soakCheck {
	count := func(v float64) string { return strconv.FormatFloat(v, 'f', 0, 64) }
	mib := func(v float64) string { return strconv.FormatFloat(v/(1<<20), 'f', 0, 64) + " MiB" }
	n := len(p.bursts)
	troughs := func(signal string) []float64 { return soakTroughs(samples, signal, p.bursts, p.end) }
	var first, last []float64
	for _, lane := range lanes {
		for _, read := range lane.reads {
			if !read.at.Before(p.start) && read.at.Before(p.start.Add(p.window)) {
				first = append(first, read.ms)
			}
			if !read.at.Before(p.end.Add(-p.window)) {
				last = append(last, read.ms)
			}
		}
	}
	return []soakCheck{
		judgeSawtooth("Memory in use", troughs("go_heap_bytes"), n, 32<<20, mib),
		judgeSawtooth("Memory of the process", troughs("process_rss_bytes"), n, 64<<20, mib),
		judgeSawtooth("Goroutines", troughs("go_goroutines"), n, 20, count),
		judgeSawtooth("Open files", troughs("open_fds"), n, 10, count),
		judgeBacklog(troughs("consumer_lag"), n, 100),
		judgeLevel("ClickHouse parts", soakBetween(samples, "ch_active_parts", p.start, p.start.Add(p.window)),
			soakBetween(samples, "ch_active_parts", p.end.Add(-p.window), p.end.Add(time.Minute)), 30),
		judgeTail(first, last),
	}
}
