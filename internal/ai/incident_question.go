// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"context"
	"maps"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"github.com/ctlplne/probectl/internal/auth"
)

// changeLookback is how long before an incident a change is still a suspect, unless configured.
const changeLookback = 24 * time.Hour

// WithChangeLookback sets how long before an incident a change is still a suspect.
func WithChangeLookback(d time.Duration) AnalyzerOption {
	return func(a *Analyzer) {
		if d > 0 {
			a.changeLookback = d
		}
	}
}

// aboutIncident turns a question about an incident into one about what the incident concerns and
// the time that it lasted, so that the answer rests on what the page of the incident shows. The
// question names the incident by its ID, asks for the latest one, or repeats a part of its title,
// as in "Why is the shop checkout failing?". The incident is read like all other evidence, from the
// caller's own tenant and with the caller's permissions. Without one the question stays as it was
// asked. A question that names an address keeps it, and only an incident about that address fits.
func (a *Analyzer) aboutIncident(ctx context.Context, p *auth.Principal, q Question) Question {
	subject := extractSubject(q)
	named := subject["target"] != "" && subject["incident_id"] != ""
	if !named && subject["prefix"] == "" && subject["node"] == "" && subject["path_test_id"] == "" {
		q = a.anchored(ctx, p, q, subject["incident_id"], subject["target"])
	}
	if q.Subject["incident_id"] != "" && !q.Range.Start.IsZero() && q.Range.changeStart.IsZero() {
		q.Range = q.Range.WithChangeStart(q.Range.Start.Add(-a.changeLookback))
	}
	return q
}

func (a *Analyzer) anchored(ctx context.Context, p *auth.Principal, q Question, id, target string) Question {
	read := Query{Domain: DomainEntities, Selector: map[string]string{}, Range: planRange(q.Range), Limit: 1}
	byTitle := false
	switch {
	case id != "":
		read.Selector["incident_id"] = id
	case target == "" && reLatestIncident.MatchString(strings.ToLower(q.Text)):
		read.Selector["latest_incident"] = "true"
	default:
		byTitle, read.Limit = true, 50
		read.Selector["target"], read.Selector["signals"] = target, "none"
	}
	found, err := a.engine.Query(ctx, p, read)
	if err != nil {
		return q // the plan reads it again and says why it could not
	}
	var about Row
	most, aboutOpen := 1, false      // one word is in too many titles
	for _, row := range found.Rows { // the newest comes first
		if row["kind"] != "incident" || id != "" && row["id"] != id {
			continue
		}
		if !byTitle {
			about = row
			break
		}
		// Of two titles that repeat as much of the question, the open incident is meant: somebody who
		// asks what happened to an office asks about today, and not about a blip that is over.
		words, open := sharedWords(q.Text, strField(row, "title")), strField(row, "status") == "open"
		if fits := onNetwork(strField(row, "target")) || row[CommonCauseField] == true; fits && (words > most || words == most && about != nil && open && !aboutOpen) {
			about, most, aboutOpen = row, words, open
		}
	}
	if about == nil || strField(about, "id") == "" {
		return q
	}
	q.Subject = maps.Clone(q.Subject)
	if q.Subject == nil {
		q.Subject = map[string]string{}
	}
	q.Subject["incident_id"] = strField(about, "id")
	// An incident with a common cause keeps the target of its first signal, and is not about that.
	if its := strField(about, "target"); target == "" && onNetwork(its) && about[CommonCauseField] != true {
		q.Subject["target"] = its
	}
	if prefix := strField(about, "prefix"); prefix != "" {
		q.Subject["prefix"] = prefix
	}
	began, last := timeField(about, "started_at"), timeField(about, "occurred_at")
	if q.Range.Start.IsZero() && q.Range.End.IsZero() && !began.IsZero() && !last.Before(began) {
		q.Range.Start, q.Range.End = began, last
	}
	return q
}

// CommonCauseField marks an incident whose signals have a cause in common. Its summary says which.
const CommonCauseField = "common_cause"

// onNetwork tells whether a target is an address or a host name. A rule also keeps an incident
// under a key of its own, which nothing else was recorded under.
func onNetwork(target string) bool {
	host := strings.ToLower(subjectHost(target))
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	return host != "" && reHost.FindString(host) == host
}

// commonWords name no incident by themselves.
var commonWords = func() map[string]bool {
	out := map[string]bool{}
	for _, word := range strings.Fields("a an and are at be by did do does down fail failed failing fails for from has have in incident is it last not now of on or over slow test tests that the there this to up was what when where which why with") {
		out[word] = true
	}
	return out
}()

// sharedWords is the length of the longest run of words that a question and a title share, without the
// common words at its ends. A run of common words alone counts for nothing.
func sharedWords(question, title string) int {
	split := func(s string) []string {
		return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	}
	asked, named, longest := split(question), split(title), 0
	for i := range asked {
		if commonWords[asked[i]] {
			continue
		}
		for j := range named {
			for run := 0; i+run < len(asked) && j+run < len(named) && asked[i+run] == named[j+run]; run++ {
				if !commonWords[asked[i+run]] {
					longest = max(longest, run+1)
				}
			}
		}
	}
	return longest
}
