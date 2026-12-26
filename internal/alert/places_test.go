// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// places is a test that some agents measure, and everybody who hears of it.
type places struct {
	t       *testing.T
	en      *Engine
	rule    Rule
	now     time.Time
	works   map[string]bool // by agent
	gone    string          // an agent that nobody knows any more
	mailErr error

	mails    []string // the subjects
	bodies   []string
	pages    []string // "trigger" or "resolve", with the key
	hooks    []string // what the webhook hears
	incident []string // what the incidents hear
	stored   map[string]NotifyState
}

func (p *places) Current(context.Context, string, map[string]string) ([]Sample, error) {
	var out []Sample
	for agent, works := range p.works {
		value := 0.0
		if works {
			value = 1
		}
		out = append(out, Sample{Labels: map[string]string{"test_id": "t-shop", "agent_id": agent, "server_address": "shop.example"}, Value: value})
	}
	slices.SortFunc(out, func(a, b Sample) int { return strings.Compare(a.Labels["agent_id"], b.Labels["agent_id"]) })
	return out, nil
}

func (p *places) Send(_ context.Context, _ []string, subject, body string) error {
	if p.mailErr != nil {
		return p.mailErr
	}
	p.mails, p.bodies = append(p.mails, strings.TrimPrefix(subject, "[probectl]")), append(p.bodies, body)
	return nil
}

func (p *places) Do(req *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(req.Body)
	var said struct {
		Action string            `json:"event_action"`
		Key    string            `json:"dedup_key"`
		State  string            `json:"state"`
		Labels map[string]string `json:"labels"`
	}
	_ = json.Unmarshal(raw, &said)
	if said.Action != "" {
		p.pages = append(p.pages, said.Action+" "+said.Key)
	} else {
		p.hooks = append(p.hooks, said.State+" "+said.Labels["agent_id"])
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}}, nil
}

func newPlaces(t *testing.T, agents ...string) *places {
	p := &places{t: t, now: time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC), works: map[string]bool{}, stored: map[string]NotifyState{}}
	for _, agent := range agents {
		p.works[agent] = true
	}
	p.rule = Rule{ID: "r-shop", TenantID: "t-a", Name: "The shop fails", Enabled: true, Metric: "probectl_probe_success", Type: Threshold, Comparison: LT, Threshold: 1, Severity: SeverityCritical,
		Channels: []ChannelSpec{{Type: "email", Recipients: []string{"ops@example.com"}}, {Type: "pagerduty", Secret: "key"}, {Type: "webhook", URL: "https://hooks.example/x"}}}
	p.lead(nil)
	return p
}

// lead starts an evaluator, as after a restart: it knows what was stored.
func (p *places) lead(restored map[string]NotifyState) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	about := func(_ context.Context, a Alert) About {
		return About{Name: "shop", Agent: "office " + strings.TrimPrefix(a.Labels["agent_id"], "agent-"), Detail: map[bool]string{true: "it answered with status 500"}[a.State == StateFiring]}
	}
	p.en = NewEngine(p, NewNotifier(ChannelDeps{Mail: p, HTTPClient: p, About: about}, log), log,
		WithAlertSink(func(_ context.Context, a Alert) {
			p.incident = append(p.incident, string(a.State)+" "+a.Labels["agent_id"])
		}),
		WithGoneCheck(func(_ context.Context, _ string, labels map[string]string, _ time.Duration) string {
			if labels["agent_id"] == p.gone {
				return "nobody measures this any more"
			}
			return ""
		}))
	p.en.RestoreNotifications(restored)
	p.en.SetNotifyHook(func(key string, state NotifyState) { p.stored[key] = state })
	p.en.clock = func() time.Time { return p.now }
}

func (p *places) after(d time.Duration, change map[string]bool) {
	p.t.Helper()
	p.now = p.now.Add(d)
	for agent, works := range change {
		p.works[agent] = works
	}
	if _, err := p.en.Evaluate(context.Background(), p.rule); err != nil {
		p.t.Fatal(err)
	}
}

func (p *places) heard(what string, got *[]string, want ...string) {
	p.t.Helper()
	if !slices.Equal(*got, want) {
		p.t.Fatalf("%s heard\n  %s\nwant\n  %s", what, strings.Join(*got, "\n  "), strings.Join(want, "\n  "))
	}
	*got = nil
}

const step = 15 * time.Second

// One failing website with three agents sent three mails with the same subject, and three more when it worked again.
func TestAFailingWebsiteIsOneMessageHoweverManyAgentsSeeIt(t *testing.T) {
	p := newPlaces(t, "agent-a", "agent-b", "agent-c")
	p.after(step, nil)
	p.heard("the mailbox", &p.mails)

	// One after the other finds out, as their turn comes.
	p.after(step, map[string]bool{"agent-b": false})
	p.after(step, map[string]bool{"agent-a": false})
	p.heard("the mailbox", &p.mails)
	p.heard("the incidents", &p.incident, "firing agent-b", "firing agent-a")
	p.heard("the webhook", &p.hooks, "firing agent-b", "firing agent-a")
	p.after(step, map[string]bool{"agent-c": false})
	p.heard("the mailbox", &p.mails, "[critical] shop fails at all 3 places: it answered with status 500")
	if body := p.bodies[0]; !strings.Contains(body, "Seen at: office b, office a, office c") {
		t.Fatalf("the mail does not name the places:\n%s", body)
	}
	if len(p.pages) != 1 || !strings.HasPrefix(p.pages[0], "trigger ") {
		t.Fatalf("the pager heard %v, want one page", p.pages)
	}
	key := strings.TrimPrefix(p.pages[0], "trigger ")
	p.heard("the incidents", &p.incident, "firing agent-c")
	p.after(10*time.Minute, nil)
	p.heard("the mailbox", &p.mails)

	// It works again when it works everywhere.
	p.after(step, map[string]bool{"agent-a": true, "agent-b": true})
	p.heard("the mailbox", &p.mails)
	p.heard("the incidents", &p.incident, "resolved agent-a", "resolved agent-b")
	p.after(step, map[string]bool{"agent-c": true})
	p.heard("the mailbox", &p.mails, "[resolved] shop works again at all 3 places")
	if p.pages[len(p.pages)-1] != "resolve "+key || len(p.pages) != 2 {
		t.Fatalf("the pager heard %v, want the end of the same page", p.pages)
	}
	p.after(step, nil)
	p.heard("the mailbox", &p.mails)
}

func TestOnePlaceThatFailsIsNamedAfterAMinute(t *testing.T) {
	p := newPlaces(t, "agent-a", "agent-b", "agent-c")
	p.after(step, nil)
	p.after(step, map[string]bool{"agent-b": false})
	for range 3 {
		p.after(step, nil)
	}
	p.heard("the mailbox", &p.mails) // 45 seconds: the others may still join in
	p.after(step, nil)
	p.heard("the mailbox", &p.mails, "[critical] shop fails at office b, one of 3 places: it answered with status 500")
	p.heard("the incidents", &p.incident, "firing agent-b")

	// It gets wider. That is told, but not every minute anew.
	p.after(step, map[string]bool{"agent-c": false})
	p.after(4*time.Minute, nil)
	p.heard("the mailbox", &p.mails)
	p.after(time.Minute, nil)
	p.heard("the mailbox", &p.mails, "[critical] shop fails at 2 of 3 places: it answered with status 500")
	p.after(step, map[string]bool{"agent-b": true, "agent-c": true})
	p.heard("the mailbox", &p.mails, "[resolved] shop works again at all 3 places")
}

func TestAShortHiccupAtOnePlaceIsNoMessage(t *testing.T) {
	p := newPlaces(t, "agent-a", "agent-b")
	p.after(step, nil)
	p.after(step, map[string]bool{"agent-b": false})
	p.after(step, map[string]bool{"agent-b": true})
	p.after(2*time.Minute, nil)
	p.heard("the mailbox", &p.mails) // neither that it fails nor that it works again
	p.heard("the pager", &p.pages)
	p.heard("the incidents", &p.incident, "firing agent-b", "resolved agent-b")
}

func TestATestOfOneAgentIsToldAtOnceAsBefore(t *testing.T) {
	p := newPlaces(t, "agent-a")
	p.after(step, map[string]bool{"agent-a": false})
	p.heard("the mailbox", &p.mails, "[critical] shop fails: it answered with status 500")
	if !strings.Contains(p.bodies[0], "Measured by: office a") {
		t.Fatalf("the mail does not say who measured it:\n%s", p.bodies[0])
	}
	p.after(step, map[string]bool{"agent-a": true})
	p.heard("the mailbox", &p.mails, "[resolved] shop works again")
}

func TestOneReminderForAllThePlacesAndNoneWhenSomebodyIsOnThem(t *testing.T) {
	p := newPlaces(t, "agent-a", "agent-b")
	p.rule.RenotifySeconds = 600
	p.after(step, nil)
	p.after(step, map[string]bool{"agent-a": false})
	p.after(step, map[string]bool{"agent-b": false})
	p.mails = nil
	for range 41 { // ten minutes and a quarter
		p.after(step, nil)
	}
	p.heard("the mailbox", &p.mails, "[critical] shop fails at all 2 places: it answered with status 500")
	for _, a := range p.en.Active() {
		if _, err := p.en.Acknowledge(a.Fingerprint, "dana@example.com"); err != nil {
			t.Fatal(err)
		}
	}
	p.after(time.Hour, nil)
	p.heard("the mailbox", &p.mails)
	p.after(step, map[string]bool{"agent-a": true, "agent-b": true})
	p.heard("the mailbox", &p.mails, "[resolved] shop works again at all 2 places")
}

func TestAMailThatFailedIsTriedAgainAndTheWebhookHearsOfItOnce(t *testing.T) {
	p := newPlaces(t, "agent-a", "agent-b")
	p.rule.Channels = append(p.rule.Channels[:1], p.rule.Channels[2:]...) // no pager
	p.mailErr = errors.New("the mail server is away")
	p.after(step, map[string]bool{"agent-a": false, "agent-b": false})
	p.after(step, nil)
	if len(p.stored) != 0 {
		t.Fatalf("stored as told, although nobody was: %v", p.stored)
	}
	p.mailErr = nil
	p.after(step, nil)
	p.heard("the mailbox", &p.mails, "[critical] shop fails at all 2 places: it answered with status 500")
	p.heard("the webhook", &p.hooks, "firing agent-a", "firing agent-b")
	if len(p.stored) != 2 {
		t.Fatalf("stored %d places, want both", len(p.stored))
	}
}

func TestANewLeaderTellsNothingTwiceAndForgetsNoAllClear(t *testing.T) {
	p := newPlaces(t, "agent-a", "agent-b")
	p.after(step, map[string]bool{"agent-a": false, "agent-b": false})
	p.mails, p.incident = nil, nil
	p.lead(p.stored)
	p.after(step, nil)
	p.after(step, map[string]bool{"agent-a": true})
	p.heard("the mailbox", &p.mails)
	p.lead(map[string]NotifyState{stateKey(p.rule.ID, map[string]string{"test_id": "t-shop", "agent_id": "agent-b", "server_address": "shop.example"}): p.stored[stateKey(p.rule.ID, map[string]string{"test_id": "t-shop", "agent_id": "agent-b", "server_address": "shop.example"})]})
	p.after(step, map[string]bool{"agent-b": true})
	p.heard("the mailbox", &p.mails, "[resolved] shop works again at all 2 places")
}

func TestAnAgentThatIsRemovedDoesNotKeepTheTestFailing(t *testing.T) {
	p := newPlaces(t, "agent-a", "agent-b")
	p.after(step, map[string]bool{"agent-a": false, "agent-b": false})
	p.mails = nil
	delete(p.works, "agent-b")
	p.after(step, map[string]bool{"agent-a": true})
	p.heard("the mailbox", &p.mails) // nobody knows how it is at the other place
	p.gone = "agent-b"
	p.after(2*time.Minute, nil)
	p.heard("the mailbox", &p.mails, "[resolved] shop works again")
}
