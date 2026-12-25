// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
)

// "Why is the CRM slower from office A than from office B?" asks for a comparison. No signal shows a
// fault there, so an analysis finds nothing, although both offices measured the answer.

var reCompares = regexp.MustCompile(`\b(?:slower|faster|longer|quicker|better|worse|compare|compared|comparison|differ|differs|different|difference|versus|vs)\b`)

// AsksToCompare says whether a question sets two places against each other.
func AsksToCompare(text string) bool { return reCompares.MatchString(strings.ToLower(text)) }

// Side is what one agent measured of the thing that is compared.
type Side struct {
	Agent   string
	TestID  string
	Works   bool
	Problem string  // why it fails, or what is poor about its answers
	Millis  float64 // how long it takes in all
	Way     float64 // of that the way there and back, 0 if it is not known
	Usual   float64 // the way there and back as it usually is, 0 if it is not known
	Slower  bool    // the way takes clearly longer than it usually does
	Step    *Step   // the longest link on its path, nil without a path
	At      time.Time
}

// Step is a link that adds more to the way than any other.
type Step struct {
	From, To string
	Hop      int
	Millis   float64
}

// CompareAnswer words what two agents measured of the same thing: how much longer one takes, whether
// that is as usual, and where on the way the time goes.
func CompareAnswer(id, tenant, question, what string, near, far Side, now time.Time) Answer {
	ans := Answer{
		ID: id, Tenant: tenant, Question: question, Model: "builtin", Confidence: ConfidenceHigh, RootCauseGrounded: true,
		Reasoning: ReasoningProvenance{Adapter: "builtin", Execution: ReasoningBuiltin, EgressConsent: ConsentNotRequired},
	}
	prefix := sessionIDPrefix()
	for i, side := range []Side{near, far} {
		e := Evidence{
			ID: fmt.Sprintf("E%s-%d", prefix, i+1), Domain: DomainMetrics, Plane: "tests", Title: what + " from " + side.Agent, Summary: side.sentence(what),
			Ref: "test:" + side.TestID, OccurredAt: side.At, Fields: Row{"test_id": side.TestID, "value": side.Millis, "unit": "ms"},
		}
		cited := []Citation{{EvidenceID: e.ID}}
		ans.Evidence, ans.RootCauseCitations = append(ans.Evidence, e), append(ans.RootCauseCitations, cited...)
		ans.Findings = append(ans.Findings, Finding{Statement: side.sentence(what) + " Measured " + ago(now.Sub(side.At)) + ".", Citations: cited})
	}
	ans.RootCause = compared(what, near, far)
	return ans
}

func (s Side) sentence(what string) string {
	if !s.Works {
		return fmt.Sprintf("From %s %s fails: %s.", s.Agent, what, s.Problem)
	}
	said := fmt.Sprintf("From %s %s takes %s", s.Agent, what, millis(s.Millis))
	if s.Way > 0 && s.Way != s.Millis {
		said += fmt.Sprintf(", of which the way there and back is %s", millis(s.Way))
	}
	said += "."
	if s.Step != nil {
		said += fmt.Sprintf(" The longest link on its path adds %s, between %s and %s (hop %d).", millis(s.Step.Millis), s.Step.From, s.Step.To, s.Step.Hop)
	}
	return said
}

func compared(what string, near, far Side) string {
	if !near.Works || !far.Works {
		return near.sentence(what) + " " + far.sentence(what)
	}
	if far.Millis < near.Millis {
		near, far = far, near
	}
	more := far.Millis - near.Millis
	if more < 2 || more < near.Millis*0.1 {
		return fmt.Sprintf("%s takes about the same from both: %s from %s and %s from %s.", capital(what), millis(near.Millis), near.Agent, millis(far.Millis), far.Agent)
	}
	out := []string{fmt.Sprintf("%s takes %s from %s and %s from %s, so %s more.", capital(what), millis(far.Millis), far.Agent, millis(near.Millis), near.Agent, millis(more))}
	longerWay := far.Way > 0 && near.Way > 0 && far.Way-near.Way >= max(2, near.Way*0.2)
	switch {
	case near.Way == 0 || far.Way == 0:
	case longerWay && far.Millis > 1.5*far.Way:
		// A page takes several trips: the name, the connection, the encryption and the answer.
		out = append(out, fmt.Sprintf("Packets from %s travel %s there and back, those from %s %s. Fetching it takes several such trips, so the difference adds up.", far.Agent, millis(far.Way), near.Agent, millis(near.Way)))
	case longerWay:
		out = append(out, fmt.Sprintf("The way makes the difference: there and back it takes %s from %s and %s from %s.", millis(far.Way), far.Agent, millis(near.Way), near.Agent))
	default:
		out = append(out, fmt.Sprintf("The way is not the reason, because it takes %s and %s there and back. The server takes longer to answer %s.", millis(far.Way), millis(near.Way), far.Agent))
	}
	if s := far.Step; s != nil && s.Millis >= 1 {
		where := fmt.Sprintf("On the path from %s the longest link adds %s, between %s and %s (hop %d)", far.Agent, millis(s.Millis), s.From, s.To, s.Hop)
		if near.Step != nil {
			where += fmt.Sprintf("; on the one from %s no link adds more than %s", near.Agent, millis(near.Step.Millis))
		}
		out = append(out, where+".")
	}
	switch {
	case far.Slower:
		out = append(out, fmt.Sprintf("That is not as usual: the way from %s normally takes %s.", far.Agent, millis(far.Usual)))
	case far.Problem != "":
		out = append(out, fmt.Sprintf("From %s %s.", far.Agent, far.Problem))
	case longerWay && far.Usual > 0 && math.Abs(far.Way-far.Usual) < 30:
		out = append(out, fmt.Sprintf("The way is as long as usual, so nothing broke: %s is farther away, or its traffic takes a longer route.", far.Agent))
	}
	return strings.Join(out, " ")
}
