// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"fmt"
	"strings"
	"time"
)

// IsTrafficQuestion reports a question about who sends or receives the most
// traffic. Root-cause analysis explains a failure; it has no answer to "which
// hosts send the most traffic?", and naming a certificate error as the "root
// cause" of a traffic question is confidently off-topic. Such a question is
// answered from flow records instead.
func IsTrafficQuestion(text string) bool {
	t := strings.ToLower(text)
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
	return false
}

// TrafficDirection is "dst" when the question asks who receives the most,
// otherwise "src".
func TrafficDirection(text string) string {
	t := strings.ToLower(text)
	if strings.Contains(t, "receiv") || strings.Contains(t, "destination") || strings.Contains(t, "inbound") {
		return "dst"
	}
	return "src"
}

// TrafficRow is one top-talker aggregate from the tenant's flow store.
type TrafficRow struct {
	Key     string
	Detail  string
	Bytes   uint64
	Packets uint64
	Flows   uint64
}

// TrafficAnswer is the cited answer to a traffic question. Each row is one
// piece of evidence, so the headline and every finding cite real flow records;
// no row means no flow data in the window, said as such rather than guessed.
func TrafficAnswer(id, tenant, question, by string, window time.Duration, rows []TrafficRow) Answer {
	ans := Answer{
		ID: id, Tenant: tenant, Question: question, Model: "builtin",
		Reasoning: ReasoningProvenance{Adapter: "builtin", Execution: ReasoningBuiltin, EgressConsent: ConsentNotRequired},
		Findings:  []Finding{}, Evidence: []Evidence{},
	}
	role := "sent"
	if by == "dst" {
		role = "received"
	}
	if len(rows) == 0 {
		ans.RootCause = fmt.Sprintf("I don't know: no flow records arrived in the last %s, so there is no traffic to rank. "+
			"Check Planes > Flow for exporter health.", window)
		ans.Confidence = ConfidenceLow
		ans.InsufficientEvidence = true
		return ans
	}
	names := make([]string, 0, len(rows))
	for i, r := range rows {
		ev := Evidence{
			ID: fmt.Sprintf("flow-top-%d", i+1), Domain: DomainEvents, Plane: "flow",
			Title:   r.Key,
			Summary: fmt.Sprintf("%s %s in the last %s (%d packets, %d flows)", humanBytes(r.Bytes), role, window, r.Packets, r.Flows),
			Fields:  Row{"bytes": r.Bytes, "packets": r.Packets, "flows": r.Flows, "detail": r.Detail},
		}
		ans.Evidence = append(ans.Evidence, ev)
		ans.Findings = append(ans.Findings, Finding{
			Statement: fmt.Sprintf("%s %s %s in the last %s.", r.Key, role, humanBytes(r.Bytes), window),
			Citations: []Citation{{EvidenceID: ev.ID}},
		})
		if i < 3 {
			names = append(names, fmt.Sprintf("%s (%s)", r.Key, humanBytes(r.Bytes)))
		}
	}
	ans.RootCause = fmt.Sprintf("The hosts that %s the most traffic in the last %s: %s.", map[string]string{"src": "sent", "dst": "received"}[by], window, strings.Join(names, ", "))
	ans.RootCauseCitations = []Citation{{EvidenceID: ans.Evidence[0].ID}}
	ans.RootCauseGrounded = true
	ans.Confidence = ConfidenceHigh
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
