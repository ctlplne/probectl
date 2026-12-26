// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Root-cause analysis explains a failure. It has no answer to "which of my tests fail?" or "is the
// path between hq and branch healthy?", and would name the loudest fault of the day instead. Such
// a question is answered from the tests, the agents and the incidents themselves, as the console's
// own pages show them.

// StateQuestion is what a question about how things are now asks for.
type StateQuestion struct {
	Tests, Agents, Incidents bool // what it is about
	All                      bool // about all of them, and not only about something that it names
	Why                      bool // it wants the cause as well
	Speed                    Order
}

// Order is which end of the tests' times a question asks for, if any.
type Order string

const (
	Slowest Order = "slowest"
	Fastest Order = "fastest"
)

var (
	reWhichOf   = regexp.MustCompile(`\b(?:which|what|any|all|both|how many|every|each|list|show)\b.*\b(?:tests?|agents?|incidents?)\b`)
	reCondition = regexp.MustCompile(`\b(?:fail|fails|failing|failed|broken|down|offline|online|up|work|works|working|pass|passes|passing|healthy|unhealthy|ok|okay|fine|open|active|wrong|reachable|unreachable|responding|alright)\b`)
	reEvery     = regexp.MustCompile(`\b(?:everything|anything|something|nothing|all well)\b`)
	reHappened  = regexp.MustCompile(`^(?:so |and |tell me )?what(?:'s| has| have)?(?: all)? (?:happened|happening|went wrong|broke|failed)\b`)
	reOverview  = regexp.MustCompile(`\bwhat(?:'s| is| are| was| were| has been)? (?:currently |now )?(?:failing|down|broken|wrong|offline|going on)\b` +
		`|\b(?:any|what|which|there) (?:other |open |current )?(?:problems?|issues?|trouble|errors?|faults?)\b` +
		`|\bhow (?:is|are) (?:my|our|the) (?:whole |entire )?(?:network|networks|site|sites|systems?|things|services)\b` +
		`|\b(?:overview|summary)\b`)
	reSpeed     = regexp.MustCompile(`\b(?:slow|slower|slowest|sluggish|laggy|lagging|fast|faster|fastest|quickest|latenc(?:y|ies)|response times?)\b`)
	reFastest   = regexp.MustCompile(`\b(?:fastest|quickest)\b`)
	reTimed     = regexp.MustCompile(`\b(?:which|what|any|all|every|each|list|show|how)\b.*\b(?:tests?|sites?|pages?|targets?)\b`)
	reCauseWord = regexp.MustCompile(`\b(?:why|causes?|caused|causing|reasons?|explain|changed|happened)\b`)
	reAsksHow   = regexp.MustCompile(`^(?:is|are|does|do|can|how|what's|what is|what are|show|give|tell)\b`)
	reMeasured  = regexp.MustCompile(`\b(?:how (?:fast|slow|quick|quickly|long|well|healthy|good|bad)|latency|round[- ]?trip|response time|rtt|loss|jitter|delay|status|state|health|slow|fast)\b`)
)

// AsksForState says whether a question is about how things are now rather than why, and what it
// is about. "Which tests fail, and why?" wants the list first.
func AsksForState(text string) (StateQuestion, bool) {
	t := strings.ToLower(strings.TrimSpace(text))
	why := reCauseWord.MatchString(t)
	if strings.HasPrefix(t, "why") || strings.Contains(t, "wrong with") {
		return StateQuestion{}, false
	}
	about := StateQuestion{Why: why}
	about.Tests, about.Agents, about.Incidents = strings.Contains(t, "test"), strings.Contains(t, "agent"), strings.Contains(t, "incident")
	if !about.Tests && !about.Agents && !about.Incidents {
		about.Tests, about.Agents, about.Incidents = true, true, true
	}
	switch {
	case reWhichOf.MatchString(t) && reCondition.MatchString(t):
		about.All = true
		return about, true
	case (reTimed.MatchString(t) || reEvery.MatchString(t)) && reSpeed.MatchString(t):
		speed := Slowest
		if reFastest.MatchString(t) {
			speed = Fastest
		}
		return StateQuestion{Tests: true, All: true, Speed: speed}, true
	case reHappened.MatchString(t) && SubjectPhrase(t) == "" && !NamesSomething(t):
		about.All, about.Why = true, false
		return about, true
	case why:
		return StateQuestion{}, false
	case reOverview.MatchString(t), reEvery.MatchString(t) && reCondition.MatchString(t):
		about.All = true
		return about, true
	default:
		return about, reAsksHow.MatchString(t) && (reMeasured.MatchString(t) || reCondition.MatchString(t))
	}
}

// NamesSomething says whether a question names an address, a host or a thing such as core-sw-1.
// "Any issues with 192.0.2.0/24?" is not about everything.
func NamesSomething(text string) bool {
	subject := extractSubject(Question{Text: text})
	return subject["target"] != "" || subject["prefix"] != "" || len(questionSubjectTerms(text)) > 0
}

// State is how the tenant's things are now. What the caller may not read is nil, and what the
// question names is in Named.
type State struct {
	Tests     []TestState
	Agents    []AgentState
	Incidents []IncidentState
	Named     []string
	More      bool // there are more tests than were read
	// Ended are incidents of the time that a question means which are over, and During is how to say that time.
	Ended  []IncidentState
	During string
	Speed  Order
}

// TestState is one test with the newest result of each agent that runs it.
type TestState struct {
	ID, Name, Kind, Target string
	Off                    bool
	Refused                string // why no agent runs it
	Problem                string // why it fails, in words
	Results                []TestReading
	Last                   time.Time // its newest result, when that is too old to say how it is now
}

// TestReading is what one agent measured last.
type TestReading struct {
	Agent  string
	Works  bool
	Millis float64
	Loss   *float64
	Poor   string // what is wrong with an answer that came: lost packets, a poor call, a slow way
	At     time.Time
	// Low and High are what Millis usually lies between, or 0 while that is not known.
	Low, High float64
	Since     time.Time // since when it works or fails without a break
	SinceSeen bool      // the break itself was seen; else Since is only the earliest that is known
}

// AgentState is one agent. LastSeen is zero for one that never connected.
type AgentState struct {
	ID, Name string
	Online   bool
	LastSeen time.Time
}

// IncidentState is one open incident.
type IncidentState struct {
	ID, Title, Severity string
	Started             time.Time
	Recovered           *time.Time // since when everything in it is over, while it waits whether it comes back
	Cause               string     // what its signals have in common, in words; empty for one about one target
}

// isOver says since when it is well again, or "".
func (i IncidentState) isOver() string {
	if i.Recovered == nil {
		return ""
	}
	return "well again since " + i.Recovered.UTC().Format("15:04:05 UTC")
}

const (
	maxStateEvidence = 50
	maxStateFindings = 6
	maxStateNames    = 3
)

// failing counts the agents for which the test fails.
func (t TestState) failing() int {
	n := 0
	for _, r := range t.Results {
		if !r.Works {
			n++
		}
	}
	return n
}

// poor is what is wrong with a test that works, and for how many agents.
func (t TestState) poor() (what string, agents int) {
	for _, r := range t.Results {
		if r.Works && r.Poor != "" {
			if agents++; what == "" {
				what = r.Poor
			}
		}
	}
	return what, agents
}

// The order puts what needs a look first.
const (
	rankFails = iota
	rankPoor
	rankRefused
	rankSilent
	rankWorks
	rankOff
)

func (t TestState) rank() int {
	_, poor := t.poor()
	switch {
	case t.Off:
		return rankOff
	case t.failing() > 0:
		return rankFails
	case poor > 0:
		return rankPoor
	case len(t.Results) == 0 && t.Refused != "":
		return rankRefused
	case len(t.Results) == 0:
		return rankSilent
	default:
		return rankWorks
	}
}

// timed says whether its times count: it answers every agent.
func (t TestState) timed() bool { return t.rank() == rankWorks || t.rank() == rankPoor }

func (t TestState) lastRun() time.Time {
	var at time.Time
	for _, r := range t.Results {
		if r.At.After(at) {
			at = r.At
		}
	}
	return at
}

// sentence says how the test is.
func (t TestState) sentence(now time.Time) string {
	switch t.rank() {
	case rankFails:
		on := ""
		if len(t.Results) > 1 {
			on = fmt.Sprintf(" on %d of %d agents", t.failing(), len(t.Results))
		}
		if t.Problem == "" {
			return fmt.Sprintf("%s fails%s.", quoted(t.Name), on)
		}
		return fmt.Sprintf("%s fails%s: %s.", quoted(t.Name), on, t.Problem)
	case rankPoor:
		what, agents := t.poor()
		on := ""
		if len(t.Results) > 1 {
			on = fmt.Sprintf(" on %d of %d agents", agents, len(t.Results))
		}
		return fmt.Sprintf("%s answers, but badly%s: %s. Newest result: %s, %s.", quoted(t.Name), on, what, t.measured(), ago(now.Sub(t.lastRun())))
	case rankRefused:
		return fmt.Sprintf("%s does not run: %s.", quoted(t.Name), t.Refused)
	case rankSilent:
		if long := lasting(now.Sub(t.Last)); !t.Last.IsZero() && long != "" {
			return quoted(t.Name) + " has had no result for " + long + "."
		}
		return quoted(t.Name) + " has no result yet."
	case rankOff:
		return quoted(t.Name) + " is switched off."
	}
	return fmt.Sprintf("%s works: %s, measured %s.", quoted(t.Name), t.measured(), ago(now.Sub(t.lastRun())))
}

// steady answers what people ask next about a test that works: since when, and whether its time is normal.
func (t TestState) steady() string {
	if t.rank() != rankWorks {
		return ""
	}
	var since time.Time
	var seen bool
	var low, high float64
	for _, r := range t.Results {
		if r.Since.After(since) {
			since, seen = r.Since, r.SinceSeen
		}
		if r.High > 0 && (high == 0 || r.Low < low) {
			low = r.Low
		}
		high = max(high, r.High)
	}
	var out string
	if !since.IsZero() {
		at := since.UTC().Format("2 January at 15:04 UTC")
		if out = " It has worked without a break since " + at + "."; !seen {
			out = " It has not failed since " + at + ", the earliest that this server remembers."
		}
	}
	if high == 0 {
		return out
	}
	between := fmt.Sprintf("between %s and %s", millis(low), millis(high))
	if millis(low) == millis(high) {
		between = "about " + millis(high)
	}
	switch now := t.millis(); {
	case now > 1.5*high && now > high+5:
		return out + " That is slower than usual: it mostly takes " + between + "."
	default:
		return out + " That is normal: it mostly takes " + between + "."
	}
}

// millis is the mean of what the agents measured.
func (t TestState) millis() float64 {
	var sum float64
	for _, r := range t.Results {
		sum += r.Millis
	}
	return sum / float64(max(len(t.Results), 1))
}

// speedSummary puts the tests that work in order of their times. One that fails gives none.
func speedSummary(tests []TestState, more bool, speed Order) string {
	var timed []TestState
	var failing []string
	for _, t := range tests {
		switch {
		case t.rank() == rankFails:
			failing = append(failing, quoted(t.Name))
		case t.timed():
			timed = append(timed, t)
		}
	}
	out := "No test gives a time now."
	if len(timed) > 0 {
		of := fmt.Sprint(len(timed))
		if more {
			of = "the first " + of
		}
		out = fmt.Sprintf("Of %s tests, %s is the %s: %s.", of, quoted(timed[0].Name), speed, timed[0].measured())
		if len(timed) == 1 {
			out = fmt.Sprintf("Only %s gives a time now: %s.", quoted(timed[0].Name), timed[0].measured())
		}
		var next []string
		for _, t := range timed[1:] {
			next = append(next, fmt.Sprintf("%s (%s)", quoted(t.Name), millis(t.millis())))
		}
		if len(next) > 0 {
			out += " Next: " + listed(next) + "."
		}
	}
	switch n := len(failing); n {
	case 0:
	case 1:
		out += " " + failing[0] + " fails, so it has no time."
	default:
		out += fmt.Sprintf(" %d tests fail, so they have no time: %s.", n, listed(failing))
	}
	return out
}

// answered says how fast a kind of test was, with a place for the time.
var answered = map[string]string{
	"icmp": "%s there and back", "agent": "%s there and back", "udp": "%s there and back",
	"tcp": "it connects in %s", "browser": "it loads in %s",
}

// measured gives the times of up to three agents, or else their mean, and the worst loss.
func (t TestState) measured() string {
	form := answered[t.Kind]
	if form == "" {
		form = "it answers in %s"
	}
	var parts []string
	var lost *float64
	for i, r := range t.Results {
		if r.Loss != nil && (lost == nil || *r.Loss > *lost) {
			lost = r.Loss
		}
		said := millis(r.Millis)
		if i == 0 {
			said = fmt.Sprintf(form, said)
		}
		if len(t.Results) > 1 && r.Agent != "" {
			said += " from " + r.Agent
		}
		parts = append(parts, said)
	}
	if len(parts) > maxStateNames {
		parts = []string{fmt.Sprintf(form, millis(t.millis())) + fmt.Sprintf(" on average from %d agents", len(t.Results))}
	}
	switch {
	case lost == nil:
	case *lost <= 0:
		parts = append(parts, "nothing lost")
	case *lost < 0.01:
		parts = append(parts, fmt.Sprintf("%.1f%% lost", *lost*100))
	default:
		parts = append(parts, fmt.Sprintf("%.0f%% lost", *lost*100))
	}
	return strings.Join(parts, ", ")
}

func millis(ms float64) string {
	switch {
	case ms >= 1000:
		return fmt.Sprintf("%.1f s", ms/1000)
	case ms >= 100:
		return fmt.Sprintf("%.0f ms", ms)
	case ms < 0.05:
		return "less than 0.1 ms"
	default:
		return fmt.Sprintf("%.1f ms", ms)
	}
}

// lasting is a time in one unit, such as "3 hours", and "" for less than a second.
func lasting(d time.Duration) string {
	for _, unit := range []struct {
		long time.Duration
		name string
	}{{24 * time.Hour, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}, {time.Second, "second"}} {
		if n := int(d / unit.long); n >= 2 || n == 1 && unit.long < time.Hour {
			return fmt.Sprintf("%d %s", n, plural(n, unit.name))
		}
	}
	return ""
}

func ago(d time.Duration) string {
	if long := lasting(d); long != "" {
		return long + " ago"
	}
	return "just now"
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func plural(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// listed joins at most three items, and says how many more there are.
func listed(items []string) string {
	if more := len(items) - maxStateNames; more > 0 {
		items = append(slices.Clone(items[:maxStateNames]), fmt.Sprintf("%d more", more))
	}
	if len(items) < 2 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// every says "the test", "both tests" or "all 5 tests".
func every(n int, word string) string {
	switch n {
	case 1:
		return "the " + word
	case 2:
		return "both " + word + "s"
	default:
		return fmt.Sprintf("all %d %ss", n, word)
	}
}

// capital begins a sentence. The name of a computer stays as it is written.
func capital(s string) string {
	if first, _, _ := strings.Cut(s, " "); strings.Contains(first, ".") {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func testsSummary(tests []TestState, more bool, now time.Time) string {
	byRank := map[int][]string{}
	count, silentWord := 0, "yet"
	for _, t := range tests {
		rank := t.rank()
		if rank == rankOff {
			continue
		}
		count++
		said := quoted(t.Name)
		switch reason := t.Problem; {
		case rank == rankFails && reason != "":
			said += " (" + reason + ")"
		case rank == rankPoor:
			what, _ := t.poor()
			said += " (" + what + ")"
		case rank == rankRefused:
			said += " (" + t.Refused + ")"
		case rank == rankSilent && !t.Last.IsZero():
			said, silentWord = said+" (the last one was "+ago(now.Sub(t.Last))+")", "now"
		}
		byRank[rank] = append(byRank[rank], said)
	}
	if count == 0 {
		return "No test is switched on."
	}
	of := fmt.Sprint(count)
	if more {
		of = "the first " + of
	}
	var out []string
	if fails := byRank[rankFails]; len(fails) == 1 && count == 1 {
		out = append(out, "The only test fails: "+fails[0]+".")
	} else if len(fails) > 0 {
		out = append(out, fmt.Sprintf("%d of %s %s: %s.", len(fails), of+" "+plural(count, "test"), oneOr(len(fails), "fails", "fail"), listed(fails)))
	}
	if poor := byRank[rankPoor]; len(poor) == 1 && count == 1 {
		out = append(out, "The only test answers, but badly: "+poor[0]+".")
	} else if len(poor) > 0 {
		out = append(out, fmt.Sprintf("%d of %s %s, but badly: %s.", len(poor), of+" "+plural(count, "test"), oneOr(len(poor), "answers", "answer"), listed(poor)))
	}
	if refused := byRank[rankRefused]; len(refused) > 0 {
		out = append(out, fmt.Sprintf("%d %s: %s.", len(refused), oneOr(len(refused), "does not run", "do not run"), listed(refused)))
	}
	if silent := byRank[rankSilent]; len(silent) > 0 {
		out = append(out, fmt.Sprintf("%d %s no result %s: %s.", len(silent), oneOr(len(silent), "has", "have"), silentWord, listed(silent)))
	}
	switch works := len(byRank[rankWorks]); {
	case works == count && count == 1:
		out = append(out, "The only test passes.")
	case works == count:
		out = append(out, capital(every(count, "test"))+" pass.")
	case works > 0:
		out = append(out, fmt.Sprintf("%d %s.", works, oneOr(works, "passes", "pass")))
	}
	return strings.Join(out, " ")
}

func oneOr(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func (a AgentState) sentence(now time.Time) string {
	switch {
	case a.Online:
		return "The agent " + a.Name + " is online."
	case a.LastSeen.IsZero():
		return "The agent " + a.Name + " has never connected."
	default:
		return "The agent " + a.Name + " is offline. It was last heard from " + ago(now.Sub(a.LastSeen)) + "."
	}
}

func agentsSummary(agents []AgentState, now time.Time) string {
	var offline []string
	count := 0
	for _, a := range agents {
		if !a.Online && a.LastSeen.IsZero() {
			continue // it never connected, so it is not missing
		}
		count++
		if !a.Online {
			offline = append(offline, a.Name+" (last heard from "+ago(now.Sub(a.LastSeen))+")")
		}
	}
	switch {
	case count == 0:
		return "No agent has connected yet."
	case len(offline) > 0:
		return fmt.Sprintf("%d of %d %s offline: %s.", len(offline), count, oneOr(len(offline), "agents is", "agents are"), listed(offline))
	case count == 1:
		return "The only agent is online."
	default:
		return capital(every(count, "agent")) + " are online."
	}
}

// incidentsSummary names the open incidents, and says of the first one that is about several things
// what these have in common: that is what is wrong, and the rest is what follows from it.
func incidentsSummary(incidents []IncidentState) string {
	// What is still going on goes first.
	incidents = slices.Clone(incidents)
	slices.SortStableFunc(incidents, func(a, b IncidentState) int { return strings.Compare(a.isOver(), b.isOver()) })
	names, cause := make([]string, len(incidents)), ""
	for i, inc := range incidents {
		names[i] = quoted(inc.Title)
		if over := inc.isOver(); over != "" {
			names[i] += " (" + over + ")"
		}
		if cause == "" && inc.Cause != "" {
			cause = " " + inc.Cause
			if len(incidents) > 1 {
				cause = " About " + quoted(inc.Title) + ": " + inc.Cause
			}
		}
	}
	switch len(incidents) {
	case 0:
		return "No incident is open."
	case 1:
		return "1 incident is open: " + names[0] + "." + cause
	default:
		return fmt.Sprintf("%d incidents are open: %s.", len(incidents), listed(names)) + cause
	}
}

// lasted says from when to when an incident went on that is over.
func (i IncidentState) lasted() string {
	if i.Recovered == nil {
		return "from " + i.Started.UTC().Format("15:04:05 UTC")
	}
	return "from " + i.Started.UTC().Format("15:04:05") + " to " + i.Recovered.UTC().Format("15:04:05 UTC")
}

// endedSummary tells what was wrong in a time and is not any more.
func endedSummary(ended []IncidentState, during string) string {
	names := make([]string, len(ended))
	for i, inc := range ended {
		names[i] = quoted(inc.Title) + " (" + inc.lasted() + ")"
	}
	switch len(ended) {
	case 0:
		return "No other incident was there " + during + "."
	case 1:
		return capital(during) + " 1 more incident was there, and is over: " + names[0] + "."
	default:
		return fmt.Sprintf("%s %d more incidents were there, and are over: %s.", capital(during), len(ended), listed(names))
	}
}

// StateAnswer words the answer. Every statement cites the test, agent or incident that it is
// about.
func StateAnswer(id, tenant, question string, st State, now time.Time) Answer {
	ans := Answer{
		ID: id, Tenant: tenant, Question: question, Model: "builtin", Confidence: ConfidenceHigh, RootCauseGrounded: true,
		Reasoning: ReasoningProvenance{Adapter: "builtin", Execution: ReasoningBuiltin, EgressConsent: ConsentNotRequired},
		Findings:  []Finding{}, Evidence: []Evidence{},
	}
	prefix := sessionIDPrefix()
	cite := func(e Evidence, statement string) {
		if len(ans.Evidence) >= maxStateEvidence {
			return
		}
		e.ID = fmt.Sprintf("E%s-%d", prefix, len(ans.Evidence)+1)
		ans.Evidence = append(ans.Evidence, e)
		ans.RootCauseCitations = append(ans.RootCauseCitations, Citation{EvidenceID: e.ID})
		if len(ans.Findings) < maxStateFindings {
			ans.Findings = append(ans.Findings, Finding{Statement: statement, Citations: []Citation{{EvidenceID: e.ID}}})
		}
	}
	tests := slices.Clone(st.Tests)
	slices.SortStableFunc(tests, func(a, b TestState) int { return a.rank() - b.rank() })
	var said []string
	switch {
	case st.Speed != "" && len(st.Named) == 0:
		slices.SortStableFunc(tests, func(a, b TestState) int {
			if a.timed() != b.timed() { // those with a time come first
				return cmp.Compare(btoi(b.timed()), btoi(a.timed()))
			}
			if !a.timed() {
				return cmp.Compare(a.rank(), b.rank())
			}
			if st.Speed == Fastest {
				return cmp.Compare(a.millis(), b.millis())
			}
			return cmp.Compare(b.millis(), a.millis())
		})
		said = append(said, speedSummary(tests, st.More, st.Speed))
	case len(st.Named) > 0:
		for _, a := range st.Agents {
			said = append(said, a.sentence(now))
		}
		if len(tests) == 1 {
			said = append(said, tests[0].sentence(now)+tests[0].steady())
			break
		}
		if len(tests) > 1 {
			said = append(said, fmt.Sprintf("%d tests are about %s. %s", len(tests), listed(st.Named), testsSummary(tests, false, now)))
		} else if len(st.Named) > 1 {
			said = append(said, "No test runs between "+listed(st.Named)+".")
		}
		told := 0
		for _, t := range tests {
			if t.timed() && told < maxStateNames {
				said, told = append(said, t.sentence(now)), told+1
			}
		}
	default:
		if len(st.Incidents) > 0 {
			said = append(said, incidentsSummary(st.Incidents))
		}
		if st.Tests != nil {
			said = append(said, testsSummary(tests, st.More, now))
		}
		if st.Incidents != nil && len(st.Incidents) == 0 {
			said = append(said, incidentsSummary(nil))
		}
		if st.During != "" {
			said = append(said, endedSummary(st.Ended, st.During))
		}
		if st.Agents != nil {
			said = append(said, agentsSummary(st.Agents, now))
		}
	}
	ans.RootCause = strings.Join(said, " ")
	for _, t := range tests {
		fields := Row{"test_id": t.ID, "target": t.Target}
		if t.timed() {
			fields["value"], fields["unit"] = t.millis(), "ms"
		}
		sentence := t.sentence(now)
		cite(Evidence{
			Domain: DomainMetrics, Plane: "tests", Title: t.Name, Summary: capital(strings.TrimPrefix(sentence, quoted(t.Name)+" ")),
			Ref: "test:" + t.ID, OccurredAt: t.lastRun(), Fields: fields,
		}, sentence)
	}
	for _, inc := range st.Incidents {
		cite(Evidence{
			Domain: DomainEntities, Plane: "incident", Severity: inc.Severity, Title: inc.Title, Summary: strings.TrimSpace("It began " + ago(now.Sub(inc.Started)) + ". " + inc.Cause),
			Ref: "incident:" + inc.ID, OccurredAt: inc.Started, Fields: Row{"id": inc.ID, "kind": "incident"},
		}, fmt.Sprintf("The incident %s is open. It began %s.", quoted(inc.Title), ago(now.Sub(inc.Started))))
	}
	for _, inc := range st.Ended {
		cite(Evidence{
			Domain: DomainEntities, Plane: "incident", Severity: inc.Severity, Title: inc.Title, Summary: strings.TrimSpace(capital(inc.lasted()) + ". " + inc.Cause),
			Ref: "incident:" + inc.ID, OccurredAt: inc.Started, Fields: Row{"id": inc.ID, "kind": "incident"},
		}, fmt.Sprintf("The incident %s is over. It lasted %s.", quoted(inc.Title), inc.lasted()))
	}
	for _, a := range st.Agents {
		if !a.Online && a.LastSeen.IsZero() && len(st.Named) == 0 {
			continue
		}
		sentence := a.sentence(now)
		cite(Evidence{
			Domain: DomainEntities, Plane: "agents", Title: a.Name, Summary: capital(strings.TrimPrefix(sentence, "The agent "+a.Name+" ")),
			Ref: "agent:" + a.ID, OccurredAt: a.LastSeen, Fields: Row{"id": a.ID, "kind": "agent"},
		}, sentence)
	}
	if len(ans.Evidence) == 0 {
		ans.RootCauseGrounded, ans.InsufficientEvidence, ans.Confidence = false, true, ConfidenceLow
	}
	return ans
}

// OnlyFailure is the test that fails when no other does.
func (st State) OnlyFailure() (TestState, bool) {
	var only TestState
	fails := 0
	for _, t := range st.Tests {
		if t.rank() == rankFails {
			only, fails = t, fails+1
		}
	}
	return only, fails == 1
}

// WithCause adds what an analysis found out about the one thing that fails to an answer that says
// how things are.
func WithCause(ans, cause Answer) Answer {
	ans.RootCause += " " + cause.RootCause
	ans.RootCauseCitations = append(ans.RootCauseCitations, cause.RootCauseCitations...)
	ans.Evidence = append(ans.Evidence, cause.Evidence...)
	ans.Findings = append(ans.Findings, cause.Findings...)
	ans.InvestigationPlan, ans.SilentPlanes = cause.InvestigationPlan, cause.SilentPlanes
	ans.Confidence, ans.Degraded = cause.Confidence, cause.Degraded
	ans.Model, ans.Reasoning = cause.Model, cause.Reasoning
	return ans
}
