// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flow_test

import (
	"encoding/csv"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// soakSample is one row that scripts/soak.sh recorded. A cell it could not read
// is absent from Values, never zero.
type soakSample struct {
	At     time.Time
	Values map[string]float64
}

func readSoakSamples(r io.Reader) ([]soakSample, error) {
	rows, err := csv.NewReader(r).ReadAll()
	if err != nil || len(rows) < 2 {
		return nil, fmt.Errorf("the recorder wrote no rows: %w", err)
	}
	var out []soakSample
	for _, row := range rows[1:] {
		sample := soakSample{Values: map[string]float64{}}
		for i, cell := range row {
			value, err := strconv.ParseFloat(cell, 64)
			if cell == "" || err != nil {
				continue
			}
			if rows[0][i] == "ts_unix" {
				sample.At = time.Unix(int64(value), 0)
			}
			sample.Values[rows[0][i]] = value
		}
		out = append(out, sample)
	}
	return out, nil
}

// soakBurst is one spell of heavy load.
type soakBurst struct{ From, To time.Time }

// soakCheck is one line of the verdict.
type soakCheck struct {
	Name, Measured, Allowed string
	OK                      bool
}

// soakTroughs is the lowest value of a signal after each burst and before the next.
func soakTroughs(samples []soakSample, signal string, bursts []soakBurst, end time.Time) []float64 {
	var out []float64
	for i, burst := range bursts {
		until := end
		if i+1 < len(bursts) {
			until = bursts[i+1].From
		}
		var lowest *float64
		for _, sample := range samples {
			value, ok := sample.Values[signal]
			if !ok || sample.At.Before(burst.To) || !sample.At.Before(until) {
				continue
			}
			if lowest == nil || value < *lowest {
				lowest = &value
			}
		}
		if lowest != nil {
			out = append(out, *lowest)
		}
	}
	return out
}

// judgeSawtooth passes when a signal falls back after every burst. Growth of up
// to a tenth of the first trough, or slack, is noise. Above a quarter it is a
// leak, and in between it is one when no trough ever fell below the last.
func judgeSawtooth(name string, troughs []float64, bursts int, slack float64, show func(float64) string) soakCheck {
	check := soakCheck{Name: name, Allowed: "falls back after each burst"}
	texts := make([]string, len(troughs))
	for i, trough := range troughs {
		texts[i] = show(trough)
	}
	check.Measured = "lowest after each burst: " + strings.Join(texts, ", ")
	if len(troughs) == 0 || len(troughs) != bursts {
		check.Measured += " (not measured after every burst)"
		return check
	}
	first, last := troughs[0], troughs[len(troughs)-1]
	fell := false
	for i := 1; i < len(troughs); i++ {
		fell = fell || troughs[i] < troughs[i-1]
	}
	growth := last - first
	check.OK = growth <= max(slack, first/10) || growth <= max(slack, first/4) && fell
	return check
}

// judgeBacklog passes when the backlog is gone before the next burst.
func judgeBacklog(troughs []float64, bursts int, allowed float64) soakCheck {
	check := soakCheck{Name: "Kafka backlog clears after each burst", Allowed: fmt.Sprintf("%.0f records or fewer", allowed),
		Measured: "lowest after each burst: " + strings.Trim(fmt.Sprintf("%.0f", troughs), "[]")}
	check.OK = len(troughs) == bursts && bursts > 0 && slices.Max(troughs) <= allowed
	return check
}

func soakBetween(samples []soakSample, signal string, from, to time.Time) []float64 {
	var out []float64
	for _, sample := range samples {
		if value, ok := sample.Values[signal]; ok && !sample.At.Before(from) && sample.At.Before(to) {
			out = append(out, value)
		}
	}
	return out
}

func quantile(values []float64, q float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := slices.Sorted(slices.Values(values))
	return sorted[min(len(sorted)-1, int(q*float64(len(sorted))))]
}

// judgeLevel passes when the end of the run holds no more than the start.
func judgeLevel(name string, first, last []float64, slack float64) soakCheck {
	a, b := quantile(first, 0.5), quantile(last, 0.5)
	return soakCheck{Name: name, Allowed: fmt.Sprintf("%.0f or fewer", max(a*1.25, a+slack)),
		Measured: fmt.Sprintf("%.0f at the start, %.0f at the end", a, b),
		OK:       len(first) > 0 && len(last) > 0 && b <= max(a*1.25, a+slack)}
}

// judgeTail passes when the slowest 5% of queries at the end are within a
// quarter of those at the start.
func judgeTail(first, last []float64) soakCheck {
	a, b := quantile(first, 0.95), quantile(last, 0.95)
	return soakCheck{Name: "Slowest 5% of queries", Allowed: fmt.Sprintf("%.0f ms or less", a*1.25),
		Measured: fmt.Sprintf("p95 %.0f ms over %d queries at the start, %.0f ms over %d at the end", a, len(first), b, len(last)),
		OK:       len(first) > 0 && len(last) > 0 && b <= a*1.25}
}

func soakReport(checks []soakCheck) string {
	var b strings.Builder
	b.WriteString("| Check | Measured | Allowed | Result |\n| --- | --- | --- | --- |\n")
	for _, check := range checks {
		result := "FAIL"
		if check.OK {
			result = "pass"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", check.Name, check.Measured, check.Allowed, result)
	}
	return b.String()
}

// TestSoakJudge holds the soak's own ruler to known shapes: a leak must fail and
// a healthy run must pass, before two hours are spent on either.
func TestSoakJudge(t *testing.T) {
	plain := func(v float64) string { return fmt.Sprintf("%.0f", v) }
	for _, tc := range []struct {
		name    string
		troughs []float64
		bursts  int
		want    bool
	}{
		{"sawtooth", []float64{100, 104, 99, 103, 101}, 5, true},
		{"staircase", []float64{100, 110, 120, 130, 140}, 5, false},
		{"slow staircase", []float64{100, 104, 108, 112, 116}, 5, false},
		{"rises once and falls back", []float64{100, 125, 118, 121, 119}, 5, true},
		{"a jump that stays", []float64{100, 160, 158, 159, 157}, 5, false},
		{"a burst without a reading", []float64{100, 100, 100}, 5, false},
		{"nothing measured", nil, 0, false},
	} {
		if got := judgeSawtooth(tc.name, tc.troughs, tc.bursts, 2, plain); got.OK != tc.want {
			t.Errorf("%s: ok=%v, want %v (%s)", tc.name, got.OK, tc.want, got.Measured)
		}
	}
	if judgeBacklog([]float64{0, 3, 900}, 3, 100).OK || !judgeBacklog([]float64{0, 3, 90}, 3, 100).OK || judgeBacklog(nil, 0, 100).OK {
		t.Error("the backlog check does not tell a cleared backlog from one that stays")
	}
	if judgeLevel("parts", []float64{100}, []float64{200}, 20).OK || !judgeLevel("parts", []float64{100}, []float64{118}, 20).OK {
		t.Error("the level check does not see growth")
	}
	if judgeTail([]float64{10, 10, 10, 10}, []float64{10, 10, 10, 13}).OK || !judgeTail([]float64{10, 11, 10, 12}, []float64{10, 11, 13, 14}).OK {
		t.Error("the tail check does not see a slower tail")
	}

	recorded := "ts_unix,go_heap_bytes,consumer_lag\n100,5,7\n160,,0\n220,3,0\n280,9,4\n340,4,1\n"
	samples, err := readSoakSamples(strings.NewReader(recorded))
	if err != nil || len(samples) != 5 {
		t.Fatalf("read %d samples: %v", len(samples), err)
	}
	if _, ok := samples[1].Values["go_heap_bytes"]; ok {
		t.Error("an empty cell reads as a value")
	}
	bursts := []soakBurst{{time.Unix(90, 0), time.Unix(120, 0)}, {time.Unix(270, 0), time.Unix(300, 0)}}
	if got := soakTroughs(samples, "go_heap_bytes", bursts, time.Unix(400, 0)); len(got) != 2 || got[0] != 3 || got[1] != 4 {
		t.Errorf("troughs = %v, want the lowest after each burst", got)
	}
}
