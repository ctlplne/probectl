// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import "regexp"

// failures are what the network libraries report, and what it means. The first match wins, so the
// precise ones come first.
var failures = []struct {
	reported *regexp.Regexp
	means    string
}{
	{regexp.MustCompile(`lookup (\S+?)\.?(?: on \S+)?: no such host`), "the name $1 does not exist"},
	{regexp.MustCompile(`lookup (\S+?)\.?(?: on \S+)?: `), "no name server gave an address for $1"},
	{regexp.MustCompile(`dns rcode NXDOMAIN with \d+ answers`), "the name does not exist"},
	{regexp.MustCompile(`dns rcode SERVFAIL with \d+ answers`), "the name server could not find out"},
	{regexp.MustCompile(`dns rcode REFUSED with \d+ answers`), "the name server does not answer this agent"},
	{regexp.MustCompile(`dns rcode NOERROR with 0 answers`), "the name has no record of this kind"},
	{regexp.MustCompile(`certificate has expired or is not yet valid`), "its certificate has expired or is not valid yet"},
	{regexp.MustCompile(`certificate is valid for (.+), not (\S+)`), "its certificate is for $1 and not for $2"},
	{regexp.MustCompile(`certificate signed by unknown authority|certificate is not trusted`), "nobody that this agent trusts has signed its certificate"},
	{regexp.MustCompile(`unexpected HTTP status (\d+) \(want ([^)]+)\)`), "it answered with status $1, expected was $2"},
	{regexp.MustCompile(`(\S+): connect: connection refused`), "nothing listens at $1"},
	{regexp.MustCompile(`connection refused`), "nothing listens there"},
	{regexp.MustCompile(`no route to host|network is unreachable|host is down`), "the agent has no way to it"},
	{regexp.MustCompile(`connection reset by peer`), "the other side cut the connection"},
	{regexp.MustCompile(`i/o timeout|deadline exceeded|Client\.Timeout|TLS handshake timeout`), "no answer in time"},
}

// PlainFailure says in words why a test failed. What it does not know stays as it was reported.
func PlainFailure(reported string) string {
	for _, f := range failures {
		if found := f.reported.FindStringSubmatchIndex(reported); found != nil {
			return string(f.reported.ExpandString(nil, f.means, reported, found))
		}
	}
	return reported
}
