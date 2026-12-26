// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"strings"
	"testing"
)

// Every failure that is known comes with something to look at first. Nothing is made up for the rest.
func TestAKnownFailureSaysWhatToCheckFirst(t *testing.T) {
	for _, f := range failures {
		if look := FirstCheck("Shop fails: " + f.means); look == "" || strings.HasSuffix(look, ".") {
			t.Errorf("%q: what to check first is %q, want the end of a sentence", f.means, look)
		}
	}
	for said, want := range map[string]string{
		"it answered with status 503, expected was 200": "the log of the server itself: it answers, and fails",
		"it answered with status 401, expected was 200": "the address, and whether the page asks for a login",
		"it answered with status 403, expected was 200": "whether the page asks for a login or refuses programs: a test can call itself something else (User-Agent)",
		"100% packet loss": "",
		"":                 "",
	} {
		if got := FirstCheck(said); got != want {
			t.Errorf("%q: %q, want %q", said, got, want)
		}
	}
}

func TestAFailureIsSaidInWords(t *testing.T) {
	for reported, want := range map[string]string{
		`Get "https://no-such-site.trial.test/": dial tcp: lookup no-such-site.trial.test on 127.0.0.11:53: no such host`: "the name no-such-site.trial.test does not exist",
		`dial tcp: lookup shop.example: i/o timeout`:            "no name server gave an address for shop.example",
		`read udp 10.21.0.10:37393->10.20.0.53:53: i/o timeout`: "the name server 10.20.0.53 did not answer",
		`read udp [fd00::2]:37393->[fd00::53]:53: i/o timeout`:  "the name server [fd00::53] did not answer",
		`dns rcode NXDOMAIN with 0 answers`:                     "the name does not exist",
		`dns rcode NOERROR with 0 answers`:                      "the name has no record of this kind",
		`Get "https://shop.example/": tls: failed to verify certificate: x509: certificate has expired or is not yet valid: current time 2026-12-23T10:00:00Z is after 2026-12-01T00:00:00Z`: "its certificate has expired or is not valid yet",
		`Get "https://a.example/": tls: failed to verify certificate: x509: certificate is valid for b.example, c.example, not a.example`:                                                    "its certificate is for b.example, c.example and not for a.example",
		`Get "https://a.example/": tls: failed to verify certificate: x509: certificate signed by unknown authority`:                                                                         "nobody that this agent trusts has signed its certificate",
		`unexpected HTTP status 503 (want 200-399)`:                                                               "it answered with status 503, expected was 200-399",
		`Get "http://10.0.0.5:8080/": dial tcp 10.0.0.5:8080: connect: connection refused`:                        "nothing listens at 10.0.0.5:8080",
		`Get "https://shop.example/": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`: "no answer in time",
		`read tcp 10.0.0.2:51000->10.0.0.5:443: read: connection reset by peer`:                                   "the other side cut the connection",
		`all 3 TCP connects to 10.0.0.5:22 failed: dial tcp 10.0.0.5:22: connect: connection refused`:             "nothing listens at 10.0.0.5:22",
		`all 3 TCP connects to db.example:5432 failed: dial tcp 192.0.2.7:5432: i/o timeout`:                      "no answer in time",
		`all 3 TCP connects to db.example:5432 failed: dial tcp: lookup db.example on 10.0.0.53:53: no such host`: "the name db.example does not exist",
		`all 3 TCP connects to db.example:5432 failed: dial tcp 10.0.0.7:5432: 10.0.0.7 is a private address, and this test may not ask those; an administrator can allow it on the test (allow_private_targets=true)`: "10.0.0.7 is inside a private network, and this test may not go there",
		`dial tcp 10.9.9.9:443: connect: no route to host`: "the agent has no way to it",
		`sip: dial udp 172.27.0.11:5060: 172.27.0.11 is a private address, and this test may not ask those; an administrator can allow it`: "172.27.0.11 is inside a private network, and this test may not go there",
		`nothing came back from pbx.example:5004 (150 packets sent): what listens there must send every packet back`:                       "nothing came back from pbx.example:5004",
		`the agent at 10.0.0.2:5004 did not answer the call (150 packets sent): UDP port 5004 must be open`:                                "the agent at 10.0.0.2:5004 did not answer the call",
		// These are words already.
		`100% packet loss`: `100% packet loss`,
		`the page does not contain "Welcome" (512 bytes read)`: `the page does not contain "Welcome" (512 bytes read)`,
		``: ``,
	} {
		if got := PlainFailure(reported); got != want {
			t.Errorf("%s\n  is said as %q, want %q", reported, got, want)
		}
	}
}
