// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"fmt"
	"regexp"
	"strings"
)

// identifierRE finds identifier-shaped words: test, agent and device names
// such as legacy-tcp, edge_01 or core-rtr-2, and addresses.
var identifierRE = regexp.MustCompile(`[a-z0-9][a-z0-9._:/-]*[a-z0-9]`)

// commonHyphenated are ordinary English words that look like identifiers.
var commonHyphenated = map[string]bool{
	"cross-plane": true, "end-to-end": true, "real-time": true, "follow-up": true, "built-in": true,
	"air-gapped": true, "top-n": true, "multi-tenant": true, "self-signed": true, "well-known": true,
	"east-west": true, "north-south": true, "round-trip": true, "dual-stack": true, "third-party": true,
}

// joiningWords are the short words English builds compounds with
// (service-to-service, man-in-the-middle, out-of-band, on-prem). A name almost
// never contains one, so a hyphenated word that does is a phrase, not a name.
// A tenant test named like a phrase is still found: the control plane matches
// the question against the tenant's real test names before the model runs.
var joiningWords = map[string]bool{
	"to": true, "of": true, "the": true, "in": true, "on": true, "by": true, "and": true, "or": true,
	"for": true, "per": true, "via": true, "vs": true, "at": true, "from": true, "with": true,
}

// ordinaryWords reports whether an identifier-shaped word is English rather
// than a name.
func ordinaryWords(w string) bool {
	if commonHyphenated[w] {
		return true
	}
	for _, part := range strings.FieldsFunc(w, func(r rune) bool { return r == '-' || r == '_' }) {
		if joiningWords[part] {
			return true
		}
	}
	return false
}

// questionSubjectTerms returns the names a question asks about: words joined
// by a hyphen or underscore (legacy-tcp, edge_01, core-rtr-2). Addresses,
// hostnames and prefixes are not returned: the planner already scopes the
// evidence to them through its selectors, and a prefix that holds an address
// never spells the address out. Plain English words are not subjects.
func questionSubjectTerms(question string) []string {
	var out []string
	seen := map[string]bool{}
	for _, w := range identifierRE.FindAllString(strings.ToLower(question), -1) {
		w = strings.Trim(w, ".:/")
		if len(w) < 4 || seen[w] || ordinaryWords(w) || !strings.ContainsAny(w, "-_") || strings.ContainsAny(w, ".:/") {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

// subjectEvidence scopes the evidence to a question that names something.
// Evidence that mentions the name anchors the answer. Other evidence stays
// only when it is a fault on a deeper plane than every fault on the named
// thing: a symptom there can be caused from below (a change, a routing event,
// a path fault upstream that never names it), but a signal on the same or a
// shallower plane elsewhere is a different problem, not this one's cause. With
// no fault on the named thing there is nothing for a deeper cause to explain.
// It returns nothing when no evidence mentions the name.
func subjectEvidence(evidence []Evidence, terms []string) []Evidence {
	var anchored, others []Evidence
	floor := 0 // the deepest plane among the named thing's own faults
	for _, e := range evidence {
		if !mentionsAny(e, terms) {
			others = append(others, e)
			continue
		}
		anchored = append(anchored, e)
		if faultCandidate(e) {
			floor = max(floor, planeCauseWeight(e.Plane))
		}
	}
	if floor == 0 {
		return anchored
	}
	for _, e := range others {
		if faultCandidate(e) && planeCauseWeight(e.Plane) > floor {
			anchored = append(anchored, e)
		}
	}
	return anchored
}

// mentionsAny reports whether the evidence's text or keyed fields name one of
// the terms.
func mentionsAny(e Evidence, terms []string) bool {
	text := strings.ToLower(e.Title + "\n" + e.Summary + "\n" + e.Ref)
	for _, key := range []string{"target", "test_id", "agent_id", "service", "node", "prefix", "title", "summary", "detail"} {
		if v, ok := e.Fields[key]; ok {
			text += "\n" + strings.ToLower(fmt.Sprint(v))
		}
	}
	for _, term := range terms {
		if strings.Contains(text, term) {
			return true
		}
	}
	return false
}
