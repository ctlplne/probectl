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
		if len(w) < 4 || seen[w] || commonHyphenated[w] || !strings.ContainsAny(w, "-_") || strings.ContainsAny(w, ".:/") {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

// evidenceMentioning keeps the evidence whose text or keyed fields name one
// of the terms.
func evidenceMentioning(evidence []Evidence, terms []string) []Evidence {
	var out []Evidence
	for _, e := range evidence {
		text := strings.ToLower(e.Title + "\n" + e.Summary + "\n" + e.Ref)
		for _, key := range []string{"target", "test_id", "agent_id", "service", "node", "prefix", "title", "summary", "detail"} {
			if v, ok := e.Fields[key]; ok {
				text += "\n" + strings.ToLower(fmt.Sprint(v))
			}
		}
		for _, term := range terms {
			if strings.Contains(text, term) {
				out = append(out, e)
				break
			}
		}
	}
	return out
}
