// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"bytes"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type unreachable struct{}

func (unreachable) Do(r *http.Request) (*http.Response, error) {
	return nil, &url.Error{Op: "Post", URL: r.URL.String(), Err: &net.DNSError{Err: "no such host", Name: r.URL.Hostname(), IsNotFound: true}}
}

// The address of a webhook is its secret. A delivery that fails says why, and neither the
// error nor the log says where it was going.
func TestAFailedDeliveryNeverNamesItsAddress(t *testing.T) {
	const key = "T0SECRET/B0SECRET"
	var logged bytes.Buffer
	n := NewNotifier(ChannelDeps{HTTPClient: unreachable{}}, slog.New(slog.NewTextHandler(&logged, nil)))
	a := Alert{TenantID: "t", RuleID: "r", RuleName: "down", State: StateFiring, Severity: SeverityCritical, At: time.Now()}
	for _, kind := range []string{"webhook", ChannelSlack, ChannelTeams, ChannelPagerDuty, ChannelOpsgenie} {
		spec := ChannelSpec{Type: kind, URL: "https://hooks.example.com/services/" + key, Secret: "routing-key-of-32-characters-long"}
		err := n.Send(t.Context(), "t", spec, a)
		if err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: the error is %v", kind, err)
		}
		if got := DeliveryProblem(err); got != "the receiver's name does not resolve" {
			t.Errorf("%s: people are told %q", kind, got)
		}
		n.Deliver(t.Context(), Rule{TenantID: "t", ID: "r", Channels: []ChannelSpec{spec}}, a)
	}
	if out := logged.String(); strings.Count(out, "no such host") != 5 || strings.Contains(out, "SECRET") {
		t.Errorf("the log says:\n%s", out)
	}
}
