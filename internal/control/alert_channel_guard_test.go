// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"testing"

	"github.com/ctlplne/probectl/internal/alert"
)

// Every URL a rule channel carries clears the SSRF + HTTPS guard when the rule
// is saved or a channel test is sent, not only webhook URLs.
func TestGuardAlertChannelsCoversEveryURLBearingChannel(t *testing.T) {
	for _, c := range []alert.ChannelSpec{
		{Type: "webhook", URL: "https://10.0.0.5/hook"},
		{Type: alert.ChannelSlack, URL: "https://127.0.0.1/services/x"},
		{Type: alert.ChannelTeams, URL: "http://teams.example/webhook"},
		{Type: alert.ChannelPagerDuty, Secret: "k", URL: "https://169.254.169.254/enqueue"},
		{Type: alert.ChannelOpsgenie, Secret: "k", URL: "https://[::1]/v2/alerts"},
	} {
		if err := guardAlertChannels([]alert.ChannelSpec{c}, nil); err == nil {
			t.Fatalf("%s destination %q must be refused", c.Type, c.URL)
		}
	}
	for _, c := range []alert.ChannelSpec{
		{Type: alert.ChannelPagerDuty, Secret: "k"},
		{Type: alert.ChannelOpsgenie, Secret: "k"},
		{Type: "email", Recipients: []string{"noc@example.com"}},
	} {
		if err := guardAlertChannels([]alert.ChannelSpec{c}, nil); err != nil {
			t.Fatalf("%s with the public endpoint must pass: %v", c.Type, err)
		}
	}
}
