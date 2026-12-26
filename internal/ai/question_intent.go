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

// usesLine finds questions about who fills a line, which want both directions of it.
var usesLine = regexp.MustCompile(`\b(?:who|what|which \w+)(?:'s| is| are)? (?:us(?:es?|ed|ing)|fill(?:s|ed|ing)?|hogg?(?:s|ed|ing)?|eat(?:s|ing)?|load(?:s|ed|ing)?|saturat(?:es?|ed|ing))\b.*\b(?:lines?|links?|bandwidth|connections?|internet|uplinks?|circuits?|wan|traffic|network)\b`)

// IsTrafficQuestion reports a question about who sends or receives the most
// traffic. Root-cause analysis explains a failure; it has no answer to "which
// hosts send the most traffic?", and naming a certificate error as the "root
// cause" of a traffic question is confidently off-topic. Such a question is
// answered from flow records instead.
func IsTrafficQuestion(text string) bool {
	t := plainText(text)
	for _, phrase := range []string{
		"most traffic", "top talker", "top talkers", "most bandwidth", "most bytes", "heaviest",
		"biggest talker", "top sources", "top source", "top destinations", "top destination",
		"sends the most", "send the most", "sending the most", "receives the most", "receive the most",
		"using the most", "uses the most", "top hosts", "busiest host", "busiest hosts",
	} {
		if strings.Contains(t, phrase) {
			return true
		}
	}
	return usesLine.MatchString(t)
}

// TrafficDirections are "dst" where a question asks who receives the most, "src" where it asks who sends the most, and
// both where it asks who uses a line.
func TrafficDirections(text string) []string {
	t := plainText(text)
	switch {
	case strings.Contains(t, "receiv") || strings.Contains(t, "destination") || strings.Contains(t, "inbound") || strings.Contains(t, "download"):
		return []string{"dst"}
	case strings.Contains(t, "send") || strings.Contains(t, "source") || strings.Contains(t, "outbound") || strings.Contains(t, "upload"):
		return []string{"src"}
	default:
		return []string{"dst", "src"}
	}
}

// TrafficRow is one top-talker aggregate from the tenant's flow store.
type TrafficRow struct {
	Key     string
	Name    string // what the tenant calls the address, if it has a name for it
	Detail  string
	Bytes   uint64
	Packets uint64
	Flows   uint64
}

func (r TrafficRow) called() string {
	if r.Name != "" {
		return r.Name + " (" + r.Key + ")"
	}
	return r.Key
}

// TrafficRanking is who sent or received the most.
type TrafficRanking struct {
	By   string // src or dst
	Rows []TrafficRow
}

// TrafficAnswer is the cited answer to a traffic question. Each row is one
// piece of evidence, so the headline and every finding cite real flow records;
// no row means no flow data in the window, said as such rather than guessed.
// where and when say which traffic that is, such as "at office a" and "in the last hour".
func TrafficAnswer(id, tenant, question string, rankings []TrafficRanking, where, when string) Answer {
	ans := plainAnswer(id, tenant, question, "")
	if where != "" {
		where = " " + where
	}
	var said []string
	for _, ranking := range rankings {
		role := map[string]string{"src": "sent", "dst": "received"}[ranking.By]
		var names []string
		for i, r := range ranking.Rows {
			ev := Evidence{
				ID: fmt.Sprintf("flow-%s-%d", ranking.By, i+1), Domain: DomainEvents, Plane: "flow", Title: r.called(),
				Summary: fmt.Sprintf("%s %s%s %s (%d packets, %d flows)", humanBytes(r.Bytes), role, where, when, r.Packets, r.Flows),
				Fields:  Row{"bytes": r.Bytes, "packets": r.Packets, "flows": r.Flows, "detail": r.Detail},
			}
			ans.Evidence = append(ans.Evidence, ev)
			ans.Findings = append(ans.Findings, Finding{Statement: fmt.Sprintf("%s %s %s%s %s.", r.called(), role, humanBytes(r.Bytes), where, when), Citations: []Citation{{EvidenceID: ev.ID}}})
			if i == 0 {
				ans.RootCauseCitations = append(ans.RootCauseCitations, Citation{EvidenceID: ev.ID})
			}
			if i < 3 {
				names = append(names, fmt.Sprintf("%s, %s", r.called(), humanBytes(r.Bytes)))
			}
		}
		if len(names) > 0 {
			said = append(said, fmt.Sprintf("The most%s %s was %s by %s.", where, when, role, strings.Join(names, "; then ")))
		}
	}
	if len(said) == 0 {
		ans.RootCause = fmt.Sprintf("I don't know: no flow records arrived%s %s, so there is no traffic to rank. Planes > Flow shows which routers send them.", where, when)
		return ans
	}
	ans.RootCause = strings.Join(said, " ")
	ans.RootCauseGrounded, ans.InsufficientEvidence, ans.Confidence = true, false, ConfidenceHigh
	return ans
}

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// NewAnswerID is the identifier generator answers use, for an answer built
// outside the analyzer (a routed traffic question).
func NewAnswerID() string { return defaultIDGen() }
