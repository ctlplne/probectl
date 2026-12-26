// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The analysis names the likeliest cause of a trouble. It took every sentence for a question about one, and gave the
// loudest signal as the "root cause" of a colleague's salary (DPR-1430). So a question is understood before it is
// answered: whether it wants something done, whether it is about the network at all, what it is about, and which time it
// means.

var reAction = regexp.MustCompile(`^(?:(?:please|now|then|ok|okay|hey|hi|can you|could you|would you|will you|i want you to|you should|you must|let's|go ahead and|just)[, ]+)*` +
	`(?:delete|remove|drop|turn (?:off|on)|switch (?:off|on)|disable|enable|create|add|change|set|stop|start|restart|reboot|shut ?down|kill|block|unblock|allow|deny|` +
	`configure|reconfigure|update|upgrade|edit|rename|resolve|close|acknowledge|ack|mute|unmute|silence|send|deploy|install|uninstall|fix|repair|reset|clear|move|assign|` +
	`approve|apply|roll ?back|revert|withdraw|announce|invite|grant|revoke|run|execute|schedule)\b`)

// WantsAction says that the text asks for something to be done, which the assistant never does.
func WantsAction(text string) bool { return reAction.MatchString(plainText(text)) }

var reChanges = regexp.MustCompile(`\bwhat(?:'s| is| was| has| have| are| were)?(?: been)? (?:changed|changing|different|new)\b` +
	`|\b(?:any|which|what|recent|latest|last|list|show|all)\b(?: \w+){0,3} changes?\b|\bwhat did (?:\w+ ){1,4}change\b|\bwho changed\b` +
	`|\b(?:did|has|have) (?:\w+ ){1,4}change[ds]?\b|^changes?\b`)

// AsksForChanges says that a question wants to know what changed, and not why something is as it is.
func AsksForChanges(text string) bool {
	t := plainText(text)
	return reChanges.MatchString(t) && !strings.HasPrefix(t, "why") && !strings.Contains(t, "cause")
}

// networkWords are words that hardly anybody uses about anything but a network and what runs in it.
var networkWords = regexp.MustCompile(`\b(?:network\w*|internet|wan|lan|vpn|wi-?fi|wlan|circuits?|carriers?|isp|routers?|routing|routes?|bgp|as ?\d+|asns?|prefix\w*|hijack\w*|rpki|roas?|` +
	`firewalls?|gateways?|servers?|hosts?|websites?|web ?pages?|dns|name ?servers?|tls|ssl|certificates?|https?|tcp|udp|icmp|ping\w*|traceroutes?|hops?|paths?|` +
	`traffic|flows?|bandwidth|throughput|packets?|loss|lossy|jitter|latenc\w*|delay\w*|slow\w*|sluggish|lagg\w*|timeouts?|timed out|errors?|fail\w*|` +
	`offline|online|unreachable|reachable|reach|reached|disconnect\w*|connectivity|connections?|outages?|incidents?|alerts?|alarms?|problems?|issues?|troubles?|faults?|` +
	`degrad\w*|flapp\w*|congest\w*|saturat\w*|spikes?|dropp?\w*|probes?|probectl|agents?|voip|mos|ddos|attack\w*|interfaces?|vlans?|snmp|ebpf|kubernetes|k8s|slos?|uptime|monitor\w*)\b`)

// AboutNetwork says that a question is about something that a network does or suffers.
func AboutNetwork(text string) bool {
	t := plainText(text)
	return networkWords.MatchString(t) || reOverview.MatchString(t) || NamesSomething(t)
}

// Conditions that a question asks about, and what stands between a thing and its condition.
const (
	conditionWords = `(?:slow\w*|fast\w*|sluggish|lagg\w*|quick\w*|fail\w*|broken?|break\w*|down|up|offline|online|unreachable|reachable|reached|unstable|unavailable|available|degraded|` +
		`not working|not responding|working|work|works|responding|answering|healthy|unhealthy|bad|poor|good|ok|okay|fine|alright|wrong|losing|dropping|dropped|flapping|red|alerting|in trouble|loaded|full|busy|congested|timing out|having \w+)`
	fillWords = `(?:(?:so|very|too|really|always|often|still|being|been|getting|be|become|suddenly|currently|now|again|not|constantly|sometimes)\s+)*`
	toBe      = `(?:is|are|was|were|does|do|did|has|have|had|can't|cannot|can|could|couldn't|isn't|aren't|wasn't|weren't|doesn't|don't|didn't|will|won't)`
)

var subjectPatterns = []*regexp.Regexp{
	regexp.MustCompile(`^(?:why|how come|since when|when)\s+` + toBe + `\s+(.+?)\s+` + fillWords + conditionWords + `\b`),
	regexp.MustCompile(`^` + toBe + `\s+(.+?)\s+` + fillWords + conditionWords + `\b`),
	regexp.MustCompile(`\b(?:wrong|the matter|up|going on|happening|happened|problems?|issues?|troubles?|trouble)\s+(?:with|to|at|in|on)\s+(.+)$`),
	regexp.MustCompile(`\b(?:state|status|health|condition|latency|loss|delay|speed)\s+(?:of|to|for|at|in)\s+(.+)$`),
	regexp.MustCompile(`^how\s+(?:is|are|was|were)\s+(.+?)(?:\s+(?:doing|working|performing|going))?$`),
	regexp.MustCompile(`^(?:what|who)\s+(?:broke|slows|is slowing|breaks)\s+(?:down\s+)?(.+)$`),
}

var (
	reQualifiers = regexp.MustCompile(`\s+(?:from|to|at|in|on|between|since|over|during|within|for|around|before|after)\s+.*$`)
	reWhen       = regexp.MustCompile(`\s*\b(?:right now|now|just now|at the moment|today|yesterday|tonight|currently|lately|recently|again|this (?:morning|afternoon|evening|week|month)|` +
		`(?:the )?(?:last|past|previous) (?:(?:\d+|two|three|four|five|six|twelve|few|couple of) )?(?:nights?|weeks?|months?|minutes?|mins?|hours?|hrs?|days?))\b.*$`)
	reArticles = regexp.MustCompile(`^(?:(?:the|a|an|my|our|your|this|that|these|those|its|some|any|all|both|whole|entire)\s+)+`)
	// wholeThings name everything, or nothing in particular.
	wholeThings = regexp.MustCompile(`^(?:|it|this|that|there|they|we|you|i|everything|anything|something|nothing|everybody|things?|all|well|network|internet|web|connections?|connectivity|traffic|lines?|links?|` +
		`tests?|agents?|sites?|systems?|services?|servers?|websites?|pages?|apps?|applications?|offices?|routers?|devices?|routes?|routing|dns|calls?|users?|people|customers?|incidents?|alerts?|probectl)$`)
)

// SubjectPhrase is what a question asks about in its own words, such as "payroll system" in "Why is the payroll system so
// slow today?". It is empty for one about everything, and for one whose form it does not know.
func SubjectPhrase(text string) string {
	t := plainText(text)
	for _, pattern := range subjectPatterns {
		found := pattern.FindStringSubmatch(t)
		if found == nil {
			continue
		}
		phrase := reWhen.ReplaceAllString(reQualifiers.ReplaceAllString(" "+found[1], ""), "")
		phrase = strings.TrimSpace(reArticles.ReplaceAllString(strings.TrimSpace(phrase), ""))
		if wholeThings.MatchString(phrase) {
			return ""
		}
		return phrase
	}
	return ""
}

func plainText(text string) string {
	t := strings.ToLower(strings.TrimSpace(strings.NewReplacer("’", "'", "‘", "'", "“", `"`, "”", `"`).Replace(text)))
	return strings.TrimRight(strings.Join(strings.Fields(t), " "), " ?!.")
}

// Span is the time that a question means.
type Span struct {
	From, To time.Time
	Words    string // how to say it, such as "today"
}

var (
	reLastN = regexp.MustCompile(`\b(?:in|over|during|within|for)?\s*(?:the )?(?:last|past|previous)\s+(\d{1,3}|two|three|four|five|six|twelve|few|couple of)?\s*(minutes?|mins?|hours?|hrs?|days?|weeks?)\b`)
	reClock = regexp.MustCompile(`\b(at|around|about|since|after|from)\s+(\d{1,2})(?::(\d{2}))?\s*(am|pm|o'clock|h)?\b`)
	counts  = map[string]int{"": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "twelve": 12, "few": 3, "couple of": 2}
)

// SpanOf reads the time that a question names. Clock times and days are those of loc.
func SpanOf(text string, now time.Time, loc *time.Location) (Span, bool) {
	t, now := plainText(text), now.In(loc)
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	if m := reLastN.FindStringSubmatch(t); m != nil {
		n, known := counts[m[1]]
		if !known {
			n, _ = strconv.Atoi(m[1])
		}
		unit := map[byte]time.Duration{'m': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour}[m[2][0]]
		words := "in the last " + strings.TrimSpace(m[1]+" "+m[2])
		return Span{now.Add(-time.Duration(max(n, 1)) * unit), now, words}, true
	}
	hour := func(h int) time.Time { return midnight.Add(time.Duration(h) * time.Hour) }
	for _, named := range []struct {
		words    string
		from, to time.Time
	}{
		{"yesterday", midnight.AddDate(0, 0, -1), midnight},
		{"last night", hour(-6), hour(6)},
		{"this morning", midnight, hour(12)},
		{"this afternoon", hour(12), hour(18)},
		{"this evening", hour(18), hour(24)},
		{"tonight", hour(18), hour(30)},
		{"this week", midnight.AddDate(0, 0, -(int(now.Weekday())+6)%7), now},
		{"last week", midnight.AddDate(0, 0, -(int(now.Weekday())+6)%7-7), midnight.AddDate(0, 0, -(int(now.Weekday())+6)%7)},
	} {
		if regexp.MustCompile(`\b` + named.words + `\b`).MatchString(t) {
			if named.to.After(now) {
				named.to = now
			}
			if named.from.Before(named.to) {
				return Span{named.from, named.to, named.words}, true
			}
		}
	}
	if m := reClock.FindStringSubmatch(t); m != nil && (m[3] != "" || m[4] != "") {
		h, _ := strconv.Atoi(m[2])
		minute, _ := strconv.Atoi(m[3])
		if m[4] == "pm" && h < 12 {
			h += 12
		}
		if h < 24 && minute < 60 {
			at := midnight.Add(time.Duration(h)*time.Hour + time.Duration(minute)*time.Minute)
			if at.After(now) { // nobody asks about the future: it was yesterday
				at = at.AddDate(0, 0, -1)
			}
			clock := fmt.Sprintf("%02d:%02d", h, minute)
			if m[1] == "since" || m[1] == "after" || m[1] == "from" {
				return Span{at, now, "since " + clock}, true
			}
			return Span{at.Add(-30 * time.Minute), at.Add(30 * time.Minute), "around " + clock}, true
		}
	}
	if regexp.MustCompile(`\b(?:today|earlier|so far)\b`).MatchString(t) {
		return Span{midnight, now, "today"}, true
	}
	return Span{}, false
}

func plainAnswer(id, tenant, question, said string) Answer {
	return Answer{ID: id, Tenant: tenant, Question: question, Model: "builtin", RootCause: said, Confidence: ConfidenceLow, InsufficientEvidence: true,
		Reasoning: ReasoningProvenance{Adapter: "builtin", Execution: ReasoningBuiltin, EgressConsent: ConsentNotRequired},
		Findings:  []Finding{}, Evidence: []Evidence{}}
}

// CannotDo answers somebody who asks for something to be done.
func CannotDo(id, tenant, question string) Answer {
	return plainAnswer(id, tenant, question, "I can't do that. I only read what probectl measures, and I change nothing. Tests, alerts and agents are changed on their own pages. "+
		"On routers and firewalls probectl changes nothing by itself: a fix is proposed on the page of an incident, and a person has to approve it.")
}

// CannotKnow answers a question about something that probectl does not measure. examples are questions that it answers.
func CannotKnow(id, tenant, question string, examples []string) Answer {
	return plainAnswer(id, tenant, question, "I can't know that. I only know what probectl measures in your network: tests, paths, traffic, routes, devices and incidents."+suggestions(examples))
}

// UnknownSubject answers a question about something that has no name in probectl. known are names that it has.
func UnknownSubject(id, tenant, question, phrase string, known []string) Answer {
	said := "I don't know " + quoted(phrase) + ". No test, agent or place is called that, so I can't say how it is."
	if len(known) > 0 {
		said += " What I know by name: " + listed(known) + "."
	}
	return plainAnswer(id, tenant, question, said)
}

func suggestions(examples []string) string {
	if len(examples) == 0 {
		return ""
	}
	return " Ask me, for example: " + strings.Join(examples, " or ") + "."
}

var englishWords = regexp.MustCompile(`\b(?:the|is|are|was|were|what|why|how|who|which|when|where|does|did|can|has|have|any|and|or|of|in|on|to|for|with|my|our|it)\b`)

// InEnglish says that the rules here can read a question. A model may understand another language.
func InEnglish(text string) bool { return englishWords.MatchString(plainText(text)) }

// WantsState says that a question asks how something is.
func WantsState(text string) bool {
	_, wants := AsksForState(text)
	return wants
}

// AsksWhy says that a question wants a cause.
func AsksWhy(text string) bool { return reCauseWord.MatchString(plainText(text)) }

// Trouble is something that was wrong with what a question names.
type Trouble struct {
	ID, Title, Severity string
	Cause               string // what the signals of the incident have in common, or ""
	From, To            time.Time
	Over                bool
	Said                []string
}

// sentence tells it: since when, what was seen, and what it is a part of.
func (t Trouble) sentence(now time.Time) string {
	at := func(when time.Time) string {
		if when = when.UTC(); when.Format(time.DateOnly) != now.UTC().Format(time.DateOnly) {
			return when.Format("2 January, 15:04:05 UTC")
		}
		return when.Format("15:04:05 UTC")
	}
	said := "It has had trouble since " + at(t.From)
	if t.Over {
		said = "It had trouble from " + at(t.From) + " to " + at(t.To)
	}
	if len(t.Said) > 0 {
		said += ": " + strings.TrimRight(strings.Join(t.Said, "; "), ".")
	}
	said += "."
	if t.Cause != "" {
		said += " The cause: " + t.Title + ". " + strings.TrimRight(t.Cause, ".") + "."
	}
	return said
}

// LikelyCause is what an analysis takes for the cause, without what it says about the trouble itself, or "" if it found none.
func (a Answer) LikelyCause() string {
	const begins = "Most likely root cause: "
	if a.InsufficientEvidence || !a.RootCauseGrounded || !strings.HasPrefix(a.RootCause, begins) {
		return ""
	}
	cause, _, _ := strings.Cut(strings.TrimPrefix(a.RootCause, begins), " What happened: ")
	return cause
}

// Suspect adds the likely cause of a trouble to an answer that tells the trouble.
func Suspect(ans, analysis Answer) Answer {
	cause := analysis.LikelyCause()
	if cause == "" {
		ans.RootCause += " I know of nothing that was changed or broke before it."
		return ans
	}
	ans.RootCause += " The likeliest cause: " + cause
	ans.RootCauseCitations = append(ans.RootCauseCitations, analysis.RootCauseCitations...)
	ans.Evidence = append(ans.Evidence, analysis.Evidence...)
	ans.Findings = append(ans.Findings, analysis.Findings...)
	ans.InvestigationPlan, ans.SilentPlanes, ans.Confidence = analysis.InvestigationPlan, analysis.SilentPlanes, analysis.Confidence
	ans.Degraded, ans.Model, ans.Reasoning = analysis.Degraded, analysis.Model, analysis.Reasoning
	return ans
}

// TroubleAnswer says how something is now, and what was wrong with it in the time that a question means.
func TroubleAnswer(id, tenant, question string, st State, troubles []Trouble, span Span, now time.Time) Answer {
	ans := StateAnswer(id, tenant, question, st, now)
	if len(troubles) == 0 {
		ans.RootCause += " I know of no trouble with it " + span.Words + "."
		return ans
	}
	prefix := sessionIDPrefix()
	for i, t := range troubles {
		sentence := t.sentence(now)
		evidence := Evidence{ID: fmt.Sprintf("T%s-%d", prefix, i+1), Domain: DomainEntities, Plane: "incident", Severity: t.Severity, Title: t.Title, Summary: sentence,
			Ref: "incident:" + t.ID, OccurredAt: t.From, Fields: Row{"id": t.ID, "kind": "incident"}}
		cited := []Citation{{EvidenceID: evidence.ID}}
		ans.Evidence = append(ans.Evidence, evidence)
		ans.Findings = append(ans.Findings, Finding{Statement: sentence, Citations: cited})
		if i == 0 {
			ans.RootCause = strings.TrimSpace(ans.RootCause + " " + sentence)
			ans.RootCauseCitations = append(ans.RootCauseCitations, cited...)
		}
	}
	if more := len(troubles) - 1; more == 1 {
		ans.RootCause += " One more trouble " + span.Words + " is listed below."
	} else if more > 1 {
		ans.RootCause += fmt.Sprintf(" %d more troubles %s are listed below.", more, span.Words)
	}
	ans.RootCauseGrounded, ans.InsufficientEvidence, ans.Confidence = true, false, ConfidenceHigh
	return ans
}

// Change is something that changed: a release that was announced, or a route or a path that was seen to change.
type Change struct {
	At                 time.Time
	What, Detail, From string // From says who told of it
	Plane, Ref         string
}

const changesTold = 6

// ChangesAnswer lists what changed in a time, the oldest first, as one reads a story.
func ChangesAnswer(id, tenant, question string, span Span, changes []Change) Answer {
	if len(changes) == 0 {
		ans := plainAnswer(id, tenant, question, "Nothing that I know of changed "+span.Words+". I know the changes that somebody or something reports to probectl, and the routes and paths that it saw change.")
		ans.Confidence = ConfidenceMedium
		return ans
	}
	ans := plainAnswer(id, tenant, question, "")
	ans.InsufficientEvidence, ans.RootCauseGrounded, ans.Confidence = false, true, ConfidenceHigh
	prefix := sessionIDPrefix()
	var told []string
	for i, change := range changes {
		sentence := "At " + change.At.UTC().Format("15:04:05 UTC on 2 January") + ": " + strings.TrimRight(change.What, ".") + "."
		evidence := Evidence{ID: fmt.Sprintf("C%s-%d", prefix, i+1), Domain: DomainEvents, Plane: change.Plane, Title: change.What, Summary: strings.TrimSpace(change.Detail), Ref: change.Ref, OccurredAt: change.At}
		if change.From != "" {
			evidence.Fields = Row{"source": change.From}
		}
		cited := []Citation{{EvidenceID: evidence.ID}}
		ans.Evidence = append(ans.Evidence, evidence)
		ans.Findings = append(ans.Findings, Finding{Statement: sentence, Citations: cited})
		if i < changesTold {
			told = append(told, change.At.UTC().Format("15:04 UTC")+" "+strings.TrimRight(change.What, "."))
			ans.RootCauseCitations = append(ans.RootCauseCitations, cited...)
		}
	}
	ans.RootCause = capital(countedChanges(len(changes))) + " " + span.Words + ": " + strings.Join(told, "; ") + "."
	if more := len(changes) - changesTold; more > 0 {
		ans.RootCause += fmt.Sprintf(" The other %d are listed below.", more)
	}
	return ans
}

func countedChanges(n int) string {
	if n == 1 {
		return "one thing changed"
	}
	return fmt.Sprintf("%d things changed", n)
}
