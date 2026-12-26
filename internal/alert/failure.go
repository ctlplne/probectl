// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"regexp"
	"strings"
)

// failures are what the network libraries report, and what it means. The first match wins, so the
// precise ones come first.
var failures = []struct {
	reported *regexp.Regexp
	means    string
}{
	{regexp.MustCompile(`lookup (\S+?)\.?(?: on \S+)?: no such host`), "the name $1 does not exist"},
	{regexp.MustCompile(`lookup (\S+?)\.?(?: on \S+)?: `), "no name server gave an address for $1"},
	{regexp.MustCompile(`read udp \S+->(\S+):53: i/o timeout`), "the name server $1 did not answer"},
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
	{regexp.MustCompile(`(\S+) is .+, and this test may not ask those`), "$1 is inside a private network, and this test may not go there"},
	{regexp.MustCompile(`nothing came back from (\S+) \(\d+ packets sent\)`), "nothing came back from $1"},
	{regexp.MustCompile(`the agent at (\S+) did not answer the call`), "the agent at $1 did not answer the call"},
	{regexp.MustCompile(`i/o timeout|deadline exceeded|Client\.Timeout|TLS handshake timeout`), "no answer in time"},
}

// checks are what to look at first, by what PlainFailure says. The first match wins.
var checks = []struct{ said, look string }{
	{"does not exist", "how the name is spelled, and whether the name server of your agents knows it"},
	{"no name server gave an address", "whether the agents reach their name server, and whether it answers"},
	{"the name server could not find out", "the name server: it knows the name, and cannot get the answer"},
	{"the name server does not answer this agent", "whether the name server lets this agent ask"},
	{"has no record of this kind", "the kind of record that the test asks for"},
	{"its certificate has expired", "the certificate on the server, and the clock of the agent"},
	{"its certificate is for", "whether the address is one that the certificate names"},
	{"has signed its certificate", "whether the certificate comes from your own authority: the test then needs its file"},
	{"it answered with status 5", "the log of the server itself: it answers, and fails"},
	{"it answered with status 403", "whether the page asks for a login or refuses programs: a test can call itself something else (User-Agent)"},
	{"it answered with status 429", "how often the test runs: the site limits that"},
	{"it answered with status", "the address, and whether the page asks for a login"},
	{"nothing listens", "whether the service runs, and whether it listens on that port"},
	{"the agent has no way to it", "the route and the firewall between the agent and the target"},
	{"the other side cut the connection", "a firewall or a proxy on the way, and the log of the server"},
	{"this test may not go there", "whether it should: an administrator can allow it for this test"},
	{"did not answer the call", "whether a firewall on the way lets its UDP port through"},
	{"the name server", "whether the name server runs, and whether a firewall on the way lets questions through (UDP port 53)"},
	{"nothing came back from", "whether something there sends the packets back"},
	{"no answer in time", "whether the target is up, and whether a firewall on the way drops the packets"},
}

// FirstCheck says what to look at first when a test fails in a way that is known, as the end of
// "What to check first: ". It is "" for everything else.
func FirstCheck(said string) string {
	for _, c := range checks {
		if strings.Contains(said, c.said) {
			return c.look
		}
	}
	return ""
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
