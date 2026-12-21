// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package mcp

import (
	"bytes"
	"encoding/json"
	"math"
	"math/big"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/alert"
)

func TestNativeStatisticSurvivesMandatoryRedactionExactly(t *testing.T) {
	redact := ai.NewEgressGate(nil, nil, ai.DefaultRedaction).RedactForTenant
	for _, tc := range []struct {
		name  string
		value float64
		// cardShaped marks values whose plain decimal carries a Luhn-valid
		// card run, so the default floor corrupts the plain encoding.
		cardShaped bool
	}{
		{"visa fraction", 0.4111111111111111, true},
		{"negative visa fraction", -0.4111111111111111, true},
		{"thirteen digit visa integer part", 4222222222222.5, true},
		{"amex fraction after two digits", 12.345678000000001, false},
		{"zero", 0, false},
		{"negative zero", math.Copysign(0, -1), false},
		{"configured sensitivity", 3, false},
		{"small", 1e-7, false},
		{"large", 1e21, false},
		{"max", math.MaxFloat64, false},
		{"smallest denormal", math.SmallestNonzeroFloat64, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plain, err := json.Marshal(map[string]float64{"v": tc.value})
			if err != nil {
				t.Fatal(err)
			}
			if tc.cardShaped && json.Valid([]byte(redact(string(plain), "tenant-a"))) {
				t.Fatal("fixture no longer shows the plain decimal breaking under the card floor")
			}
			value := NativeStatistic(tc.value)
			native, err := json.Marshal(struct {
				V   NativeStatistic  `json:"v"`
				Ref *NativeStatistic `json:"ref"`
			}{value, &value})
			if err != nil {
				t.Fatal(err)
			}
			redacted := redact(string(native), "tenant-a")
			if redacted != string(native) {
				t.Fatalf("redaction changed a typed statistic: %s -> %s", native, redacted)
			}
			var got struct {
				V   float64  `json:"v"`
				Ref *float64 `json:"ref"`
			}
			if err := json.Unmarshal([]byte(redacted), &got); err != nil {
				t.Fatal(err)
			}
			if math.Float64bits(got.V) != math.Float64bits(tc.value) || got.Ref == nil || math.Float64bits(*got.Ref) != math.Float64bits(tc.value) {
				t.Fatalf("statistic changed: got %v and %v, want %v", got.V, got.Ref, tc.value)
			}
		})
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := json.Marshal(NativeStatistic(bad)); err == nil {
			t.Fatalf("non-finite statistic %v encoded", bad)
		}
	}
	if NativeStatisticRef(nil) != nil {
		t.Fatal("an absent statistic became present")
	}
	if raw, err := json.Marshal(NativeStatistic(0.4111111111111111)); err != nil || string(raw) != `4.111111111111111e-01` {
		t.Fatalf("statistic encoded as %s (%v)", raw, err)
	}
}

func TestNativeMeasurementsRewriteOnlyFractionalNumbersLosslessly(t *testing.T) {
	redact := ai.NewEgressGate(nil, nil, ai.DefaultRedaction).RedactForTenant
	doc := `{"rtt_ms":0.4111111111111111,"bytes":4222222222222.5,"jsonb":0.41111111111111111111,"tiny":0.000123,` +
		`"neg":-12.5e3,"zero":-0.0,"hundred":100.0,"count":42,"wide_count":9007199254740993,` +
		`"note":"rtt 0.4111111111111111 \"quoted\" 4222222222222.5","nested":[{"loss":1.5E-7},true,false,null,-3]}`
	plain := redact(doc, "tenant-a")
	if json.Valid([]byte(plain)) {
		t.Fatal("fixture no longer shows plain measured decimals breaking under the card floor")
	}
	native, err := NativeMeasurements([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"rtt_ms":4.111111111111111e-01,"bytes":4.2222222222225e+12,"jsonb":4.1111111111111111111e-01,"tiny":1.23e-04,` +
		`"neg":-1.25e+04,"zero":-0e+00,"hundred":1e+02,"count":42,"wide_count":9007199254740993,` +
		`"note":"rtt 0.4111111111111111 \"quoted\" 4222222222222.5","nested":[{"loss":1.5e-07},true,false,null,-3]}`
	if string(native) != want {
		t.Fatalf("measurement document rewritten as\n%s\nwant\n%s", native, want)
	}
	redacted := redact(string(native), "tenant-a")
	if !json.Valid([]byte(redacted)) {
		t.Fatalf("measurement document broke under redaction: %s", redacted)
	}
	if strings.Contains(redacted, "0.4111111111111111 ") || strings.Contains(redacted, "4222222222222.5\"") {
		t.Fatal("text inside a string escaped full redaction")
	}
	numbers := func(raw string) map[string]json.Number {
		decoder := json.NewDecoder(bytes.NewReader([]byte(raw)))
		decoder.UseNumber()
		var value map[string]any
		if err := decoder.Decode(&value); err != nil {
			t.Fatal(err)
		}
		out := map[string]json.Number{}
		for key, item := range value {
			if number, ok := item.(json.Number); ok {
				out[key] = number
			}
		}
		return out
	}
	before, after := numbers(doc), numbers(redacted)
	for key, number := range before {
		a, ok := new(big.Rat).SetString(string(number))
		b, ok2 := new(big.Rat).SetString(string(after[key]))
		if !ok || !ok2 || a.Cmp(b) != 0 {
			t.Fatalf("%s changed from %s to %s", key, number, after[key])
		}
	}
	for _, bad := range []string{`{"x":1e10000}`, `{"x":0.1e-9999}`, `{"x":1.`, `not json`} {
		if _, err := NativeMeasurements([]byte(bad)); err == nil {
			t.Fatalf("%s was accepted", bad)
		}
	}
}

// Rule and seasonal-source numbers an operator configured are numbers, not
// text: a card-shaped value must reach the caller instead of failing the tool.
func TestNativeAlertConfigurationNumbersSurviveRedaction(t *testing.T) {
	redact := ai.NewEgressGate(nil, nil, ai.DefaultRedaction).RedactForTenant
	const id = "11111111-1111-4111-8111-111111111111"
	rule := alert.Rule{ID: id, TenantID: id, Name: "edge01.corp.example.com errors", Type: alert.Baseline, Threshold: 4111111111111111, Sensitivity: 0.4111111111111111}
	state := alert.SeasonalSourceState{RuleID: id, Source: &alert.SeasonalBaselineInput{Timezone: "UTC", MinimumChange: 4222222222222.5, TestID: id}}
	for name, value := range map[string]any{"rule": nativeRule(rule), "seasonal": projectSeasonalSourceState(state)} {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Name        string  `json:"name"`
			Threshold   float64 `json:"threshold"`
			Sensitivity float64 `json:"sensitivity"`
			Source      *struct {
				MinimumChange float64 `json:"minimum_change"`
				TestID        string  `json:"test_id"`
			} `json:"source"`
		}
		if err := json.Unmarshal([]byte(redact(string(raw), id)), &got); err != nil {
			t.Fatalf("%s broke under redaction: %v", name, err)
		}
		switch name {
		case "rule":
			if got.Threshold != rule.Threshold || got.Sensitivity != rule.Sensitivity || got.Name == rule.Name {
				t.Fatal("rule numbers changed or rule text bypassed full redaction")
			}
		case "seasonal":
			if got.Source == nil || got.Source.MinimumChange != 4222222222222.5 || got.Source.TestID != id {
				t.Fatal("seasonal minimum change or test identity changed")
			}
		}
	}
	if raw, err := json.Marshal(nativeRule(alert.Rule{ID: id, Type: alert.Threshold})); err != nil || strings.Contains(string(raw), `"threshold":`) || strings.Contains(string(raw), `"sensitivity":`) {
		t.Fatalf("absent rule numbers became present: %s", raw)
	}
}
