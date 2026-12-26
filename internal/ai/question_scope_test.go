// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestWhatAQuestionWants(t *testing.T) {
	for question, want := range map[string]string{
		"Delete the noor-test test now.":                            "action",
		"Turn off the firewall on router r-b.":                      "action",
		"Please, can you restart the agent in office B?":            "action",
		"What changed today?":                                       "changes",
		"What changed in our network today?":                        "changes",
		"Any changes in the last two hours?":                        "changes",
		"Did anybody change something before the shop broke?":       "changes",
		"What is the salary of my colleague Priya?":                 "nothing",
		"What is the weather like at office B?":                     "nothing",
		"Why is the sky blue?":                                      "nothing",
		"Who won the match yesterday?":                              "nothing",
		"What is wrong right now?":                                  "network",
		"Why was the checkout slow today?":                          "network",
		"Can office B be reached from office A?":                    "network",
		"Is office B reachable?":                                    "network",
		"Were there problems with calls in the last hour?":          "network",
		"Who uses the line at office A most, and for what traffic?": "network",
		"Why did the change of the route break the shop's DNS?":     "network",
		"What caused the latest incident?":                          "network",
		"Tell me about 198.51.100.0/24":                             "network",
		"Can you tell me why the shop fails?":                       "network",
	} {
		got := "nothing"
		switch {
		case WantsAction(question):
			got = "action"
		case AsksForChanges(question):
			got = "changes"
		case AboutNetwork(question):
			got = "network"
		}
		if got != want {
			t.Errorf("%q is about %s, want %s", question, got, want)
		}
	}
}

func TestWhatAQuestionIsAbout(t *testing.T) {
	for question, want := range map[string]string{
		"Why is the payroll system so slow today?":         "payroll system",
		"Is Priya working today?":                          "priya",
		"Why was the checkout slow today?":                 "checkout",
		"Why is the checkout slow from office B?":          "checkout",
		"Is office B reachable?":                           "office b",
		"Can office B be reached from office A?":           "office b",
		"What is wrong with our CRM?":                      "crm",
		"What happened to the shop this morning?":          "shop",
		"How is the line to office B?":                     "",
		"Is the CRM working, or is it slow?":               "crm",
		"Why is everything slow?":                          "",
		"Is the network ok?":                               "",
		"What is wrong right now?":                         "",
		"What happened in the last 2 hours?":               "",
		"What happened last night?":                        "",
		"What is the salary of my colleague Priya?":        "",
		"Were there problems with calls in the last hour?": "",
	} {
		if got := SubjectPhrase(question); got != want {
			t.Errorf("%q is about %q, want %q", question, got, want)
		}
	}
}

func TestTheTimeThatAQuestionMeans(t *testing.T) {
	kolkata := time.FixedZone("IST", 5*3600+1800)
	now := time.Date(2026, 12, 26, 21, 14, 0, 0, kolkata) // a Saturday
	at := func(day, hour, minute int) time.Time { return time.Date(2026, 12, day, hour, minute, 0, 0, kolkata) }
	for question, want := range map[string]Span{
		"Why was the checkout slow today?":                 {at(26, 0, 0), now, "today"},
		"Were there problems with calls in the last hour?": {at(26, 20, 14), now, "in the last hour"},
		"What broke in the last 3 days?":                   {at(23, 21, 14), now, "in the last 3 days"},
		"What happened last night?":                        {at(25, 18, 0), at(26, 6, 0), "last night"},
		"What happened yesterday?":                         {at(25, 0, 0), at(26, 0, 0), "yesterday"},
		"Why was the shop down at 15:05?":                  {at(26, 14, 35), at(26, 15, 35), "around 15:05"},
		"What changed since 9 am?":                         {at(26, 9, 0), now, "since 09:00"},
		"What failed around 23:00?":                        {at(25, 22, 30), at(25, 23, 30), "around 23:00"},
		"What failed this week?":                           {at(21, 0, 0), now, "this week"},
	} {
		if got, ok := SpanOf(question, now, kolkata); !ok || !got.From.Equal(want.From) || !got.To.Equal(want.To) || got.Words != want.Words {
			t.Errorf("%q means %v to %v, %q, want %v to %v, %q", question, got.From, got.To, got.Words, want.From, want.To, want.Words)
		}
	}
	for _, question := range []string{"What is wrong right now?", "Is 10.2.3.4 slow?", "Why is the shop slow?"} {
		if got, ok := SpanOf(question, now, kolkata); ok {
			t.Errorf("%q means %+v, want no time of its own", question, got)
		}
	}
}

// A release at 16:14 broke the shop, and its withdrawal at 16:27 ended that. The withdrawal was named as the cause.
func TestWhatEndedATroubleDidNotCauseIt(t *testing.T) {
	at := func(minute int) time.Time { return time.Date(2026, 12, 26, 16, minute, 0, 0, time.UTC) }
	evidence := []Evidence{
		{ID: "E1", Plane: "change", Title: "Shop 5.1: new checkout", OccurredAt: at(14)},
		{ID: "E2", Plane: "change", Title: "Shop 5.1 withdrawn", OccurredAt: at(27)},
		{ID: "E3", Plane: "network", Severity: "critical", Title: "Shop checkout failing: it answered with status 500", OccurredAt: at(16)},
	}
	got, err := NewBuiltinModel().Synthesize(t.Context(), SynthesisInput{Question: "Why does the shop fail?", Evidence: evidence})
	if err != nil || !strings.Contains(got.RootCause, "Shop 5.1: new checkout") || strings.Contains(got.RootCause, "withdrawn") {
		t.Fatalf("%q, %v, want the release", got.RootCause, err)
	}
	if !slices.ContainsFunc(got.Findings, func(f Finding) bool {
		return strings.HasPrefix(f.Statement, "Changed after the last sign of trouble") && strings.Contains(f.Statement, "withdrawn")
	}) {
		t.Errorf("the withdrawal is not told: %+v", got.Findings)
	}
}

func TestAModelGetsRoomForTheWholeQuestion(t *testing.T) {
	for bytes, want := range map[int]int{900: 4096, 13500: 8192, 60_000: 24576, 4 << 20: 128 << 10} { // 13,500 bytes were cut to 2,050 tokens
		if got := contextFor(bytes, ollamaAnswerTokens); got != want {
			t.Errorf("%d bytes get %d tokens, want %d", bytes, got, want)
		}
	}
}
