// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"testing"
	"time"
)

func TestAsksToCompare(t *testing.T) {
	for question, want := range map[string]bool{
		"Why is crm.example slower from probe-a than from probe-b?": true,
		"Compare probe-a and probe-b":                               true,
		"What is the difference between probe-a and probe-b?":       true,
		"Why is the shop slow?":                                     false,
		"Is the path between probe-a and probe-b healthy?":          false,
	} {
		if got := AsksToCompare(question); got != want {
			t.Errorf("%q compares: %t, want %t", question, got, want)
		}
	}
}

// The evaluation of v0.7.12 asked why a page was twice as slow from office A, and was told that there was
// not enough evidence, although both offices had measured it and both paths were there (DPR-1336).
func TestTwoPlacesAreCompared(t *testing.T) {
	now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	a := Side{Agent: "probe-a", TestID: "t", Works: true, Millis: 78, Way: 38, Usual: 37, At: now, Step: &Step{From: "isp-a-1", To: "203.0.113.1", Hop: 4, Millis: 24}}
	b := Side{Agent: "probe-b", TestID: "t", Works: true, Millis: 33, Way: 17, Usual: 17, At: now, Step: &Step{From: "isp-b-1", To: "203.0.113.1", Hop: 4, Millis: 6}}
	slowServer, sick, down, same := a, a, b, a
	slowServer.Way, slowServer.Usual, slowServer.Step = 18, 18, nil
	sick.Way, sick.Millis, sick.Slower = 119, 260, true
	down.Works, down.Problem = false, "no answer in time"
	same.Agent, same.Millis = "probe-c", 80
	const farther = "crm.example takes 78.0 ms from probe-a and 33.0 ms from probe-b, so 45.0 ms more. " +
		"Packets from probe-a travel 38.0 ms there and back, those from probe-b 17.0 ms. Fetching it takes several such trips, so the difference adds up. " +
		"On the path from probe-a the longest link adds 24.0 ms, between isp-a-1 and 203.0.113.1 (hop 4); on the one from probe-b no link adds more than 6.0 ms. " +
		"The way is as long as usual, so nothing broke: probe-a is farther away, or its traffic takes a longer route."
	for name, c := range map[string]struct {
		near, far Side
		want      string
	}{
		"farther away":       {b, a, farther},
		"in the other order": {a, b, farther},
		"the server takes longer": {b, slowServer, "crm.example takes 78.0 ms from probe-a and 33.0 ms from probe-b, so 45.0 ms more. " +
			"The way is not the reason, because it takes 18.0 ms and 17.0 ms there and back. The server takes longer to answer probe-a."},
		"slower than usual": {b, sick, "crm.example takes 260 ms from probe-a and 33.0 ms from probe-b, so 227 ms more. " +
			"Packets from probe-a travel 119 ms there and back, those from probe-b 17.0 ms. Fetching it takes several such trips, so the difference adds up. " +
			"On the path from probe-a the longest link adds 24.0 ms, between isp-a-1 and 203.0.113.1 (hop 4); on the one from probe-b no link adds more than 6.0 ms. " +
			"That is not as usual: the way from probe-a normally takes 37.0 ms."},
		"one of them fails": {down, a, "From probe-b crm.example fails: no answer in time. " +
			"From probe-a crm.example takes 78.0 ms, of which the way there and back is 38.0 ms. The longest link on its path adds 24.0 ms, between isp-a-1 and 203.0.113.1 (hop 4)."},
		"about the same": {a, same, "crm.example takes about the same from both: 78.0 ms from probe-a and 80.0 ms from probe-c."},
	} {
		ans := CompareAnswer("id", "tenant", "question", "crm.example", c.near, c.far, now)
		if ans.RootCause != c.want {
			t.Errorf("%s:\n got %s\nwant %s", name, ans.RootCause, c.want)
		}
		if len(ans.Evidence) != 2 || len(ans.RootCauseCitations) != 2 || len(groundFindings(ans.Findings, ans.Evidence)) != 2 {
			t.Errorf("%s: %d items of evidence, %d findings", name, len(ans.Evidence), len(ans.Findings))
		}
	}
}
