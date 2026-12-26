// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// chatService stands in for a chat service: it keeps what each address was sent.
type chatService struct {
	mu   sync.Mutex
	down bool
	sent map[string][]string
}

func (c *chatService) Do(r *http.Request) (*http.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	status := http.StatusOK
	if c.down {
		status = http.StatusBadGateway
	} else {
		var message struct{ Text string }
		if err := json.NewDecoder(r.Body).Decode(&message); err != nil {
			return nil, err
		}
		c.sent[r.URL.String()] = append(c.sent[r.URL.String()], message.Text)
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(nil))}, nil
}

func (c *chatService) heard(address string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.sent[address], "; ")
}

func TestChannelsNamedOnceServeRulesAndHearAboutIncidents(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	chat := &chatService{sent: map[string][]string{}}
	deps := alert.ChannelDeps{HTTPClient: chat}
	f.server.WithAlertChannelDeps(deps)
	socket := httptest.NewTLSServer(f.server.Handler())
	t.Cleanup(socket.Close)
	owner, other := f.tenants[0], f.tenants[1]
	for _, tenant := range f.tenants {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for _, permission := range []string{permAlertRead, permAlertWrite, permIncidentRead} {
				if err := (store.Roles{}).AddPermission(ctx, sc, f.roles[tenant], permission); err != nil {
					return err
				}
			}
			return nil
		})
	}
	call := func(tenant, method, path string, body any, want int, into any) string {
		t.Helper()
		raw := callSeasonalAPI(t, socket, f.tokens[tenant], method, path, body, want)
		if bytes.Contains(raw, []byte("T0/B0")) || bytes.Contains(raw, []byte("signing-key")) {
			t.Errorf("%s %s gave away an address or a key: %s", method, path, raw)
		}
		if into != nil {
			if err := json.Unmarshal(raw, into); err != nil {
				t.Fatal(err)
			}
		}
		return string(raw)
	}
	raise := func(tenant, kind, title string, severity incident.Severity, rule ...string) string {
		t.Helper()
		signal := incident.Signal{TenantID: tenant, Plane: "bgp", Kind: kind, Severity: severity, Title: title, Summary: "because", Target: title, OccurredAt: time.Now()}
		if len(rule) == 1 {
			signal.Attributes = map[string]string{"rule_id": rule[0]}
		}
		item, err := BuildCorrelator(f.pool, time.Minute, f.server.log).Ingest(t.Context(), signal)
		if err != nil {
			t.Fatal(err)
		}
		return item.ID
	}
	const slack = "https://hooks.example.com/services/T0/B0/"

	raise(owner, "bgp.possible_hijack", "from before", incident.SeverityCritical)
	var noc, quiet, elsewhere notificationChannelView
	call(owner, http.MethodPost, "/v1/notification-channels", map[string]any{"name": "NOC", "type": "slack", "url": slack + "noc", "incidents": "warning"}, http.StatusCreated, &noc)
	call(owner, http.MethodPost, "/v1/notification-channels", map[string]any{"name": "Rules only", "type": "slack", "url": slack + "rules"}, http.StatusCreated, &quiet)
	call(other, http.MethodPost, "/v1/notification-channels", map[string]any{"name": "NOC", "type": "slack", "url": slack + "other", "incidents": "info"}, http.StatusCreated, &elsewhere)
	if noc.To != "hooks.example.com" || noc.Incidents != "warning" || quiet.Incidents != "none" || noc.LastSentAt != nil {
		t.Errorf("the new channels are %+v and %+v", noc, quiet)
	}
	for _, bad := range []map[string]any{
		{"name": "NOC", "type": "slack", "url": slack + "again"}, // the name is taken
		{"name": "x", "type": "slack"},                           // where to?
		{"name": "x", "type": "slack", "url": "http://hooks.example.com/x"},
		{"name": "x", "type": "webhook", "url": "https://127.0.0.1/x"},
		{"name": "x", "type": "email", "recipients": []string{"nobody"}},
		{"name": "x", "type": "saved", "channel_id": noc.ID},
		{"name": "", "type": "slack", "url": slack + "x"},
	} {
		want := http.StatusUnprocessableEntity
		if bad["name"] == "NOC" {
			want = http.StatusConflict
		}
		if bad["type"] == "saved" {
			want = http.StatusBadRequest // it knows no channel_id
		}
		call(owner, http.MethodPost, "/v1/notification-channels", bad, want, nil)
	}

	call(owner, http.MethodPost, "/v1/notification-channels/"+noc.ID+"/test", nil, http.StatusAccepted, nil)
	if got := chat.heard(slack + "noc"); !strings.Contains(got, "Test message to NOC") {
		t.Errorf("the test said %q", got)
	}
	call(other, http.MethodPost, "/v1/notification-channels/"+noc.ID+"/test", nil, http.StatusNotFound, nil)
	call(other, http.MethodDelete, "/v1/notification-channels/"+noc.ID, nil, http.StatusNotFound, nil)

	// Incidents.
	messenger := NewIncidentMessenger(f.pool, deps, f.server.log)
	clock := time.Now()
	messenger.now = func() time.Time { return clock }
	look := func() {
		t.Helper()
		for _, tenant := range f.tenants {
			if err := messenger.serve(t.Context(), tenancy.ID(tenant)); err != nil {
				t.Fatal(err)
			}
		}
	}
	chat.sent = map[string][]string{}
	hijack := raise(owner, "bgp.possible_hijack", "AS64666 announces 203.0.113.0/24", incident.SeverityCritical)
	raise(owner, "bgp.path_change", "a path changed", incident.SeverityInfo)     // too mild for this channel
	raise(other, "outage.vantage_detected", "tests fail", incident.SeverityInfo) // another tenant's
	look()
	look()
	if got, want := chat.heard(slack+"noc"), "🔴 *AS64666 announces 203.0.113.0/24: because*\nprobectl (critical)"; got != want {
		t.Errorf("the channel heard %q, want %q once", got, want)
	}

	// Alert rules raise most incidents. The seven default rules tell nobody, and with them the channel that asked for
	// incidents heard nothing of a line that was bad for an hour (DPR-1344).
	ruleThatTells := func(name string, channels ...map[string]any) string {
		t.Helper()
		var rule alert.Rule
		call(owner, http.MethodPost, "/v1/alerts", map[string]any{"name": name, "metric": "probectl_probe_loss_ratio", "type": "threshold", "comparison": "gt", "threshold": 0.5,
			"channels": append([]map[string]any{}, channels...)}, http.StatusCreated, &rule)
		return rule.ID
	}
	told, untold := ruleThatTells("told", map[string]any{"type": "saved", "channel_id": noc.ID}), ruleThatTells("untold")
	raise(owner, "alert.firing", "it heard of this", incident.SeverityCritical, told)
	raise(owner, "alert.firing", "nobody heard of this", incident.SeverityWarning, untold)
	line := raise(owner, "alert.firing", "Connection trouble at probe-b", incident.SeverityWarning, told)
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `UPDATE incidents SET cause_key = 'place:b', cause_summary = 'All 8 tests from probe-b are in trouble.' WHERE id = $1`, line)
		return err
	})
	look()
	look()
	heard := chat.heard(slack + "noc")
	for part, times := range map[string]int{"it heard of this": 0, "nobody heard of this: because": 1, "Connection trouble at probe-b: All 8 tests from probe-b are in trouble.": 1} {
		if strings.Count(heard, part) != times {
			t.Errorf("%q was told %d times, want %d: %q", part, strings.Count(heard, part), times, heard)
		}
	}
	if got := chat.heard(slack + "rules"); got != "" {
		t.Errorf("a channel that asked for no incidents heard %q", got)
	}
	if got := chat.heard(slack + "other"); !strings.Contains(got, "tests fail") || strings.Contains(got, "AS64666") {
		t.Errorf("the other tenant heard %q", got)
	}

	// The receiver is away: the message waits, and people see why.
	chat.down = true
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := (store.Incidents{}).Resolve(ctx, sc, hijack)
		return err
	})
	look()
	var list struct{ Items []notificationChannelView }
	call(owner, http.MethodGet, "/v1/notification-channels", nil, http.StatusOK, &list)
	if len(list.Items) != 2 || list.Items[0].Problem != "the receiver answered with status 502" || list.Items[0].FailedAt == nil {
		t.Errorf("the list says %+v", list.Items)
	}
	chat.down = false
	look() // too early to try again
	if got := chat.heard(slack + "noc"); strings.Contains(got, "resolved") {
		t.Errorf("it was tried again at once: %q", got)
	}
	clock = clock.Add(time.Minute)
	look()
	look()
	if got := chat.heard(slack + "noc"); strings.Count(got, "✅ *Over: AS64666 announces 203.0.113.0/24") != 1 {
		t.Errorf("the end of it was told as %q", got)
	}

	// Rules name a channel, and get the channel itself when they fire.
	saved := func(id string) map[string]any {
		return map[string]any{"name": "loss " + id, "metric": "probectl_probe_loss_ratio", "type": "threshold", "comparison": "gt", "threshold": 0.5,
			"channels": []map[string]any{{"type": "saved", "channel_id": id}}}
	}
	call(other, http.MethodPost, "/v1/alerts", saved(noc.ID), http.StatusUnprocessableEntity, nil)
	var rule alert.Rule
	call(owner, http.MethodPost, "/v1/alerts", saved(noc.ID), http.StatusCreated, &rule)
	if len(rule.Channels) != 1 || rule.Channels[0].ChannelID != noc.ID {
		t.Errorf("the rule sends to %+v", rule.Channels)
	}
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		rules, err := (store.AlertRules{}).ListEnabledOrdinary(ctx, sc)
		for _, r := range rules {
			if r.ID == rule.ID && (len(r.Channels) != 1 || r.Channels[0].URL != slack+"noc") {
				t.Errorf("for delivery the rule holds %+v", r.Channels)
			}
		}
		return err
	})
	call(owner, http.MethodDelete, "/v1/notification-channels/"+noc.ID, nil, http.StatusConflict, nil)

	// A change keeps what is left out, and never moves a key to another address.
	var hook notificationChannelView
	call(owner, http.MethodPost, "/v1/notification-channels", map[string]any{"name": "Hook", "type": "webhook", "url": "https://a.example.com/x", "secret": "signing-key"}, http.StatusCreated, &hook)
	call(owner, http.MethodPut, "/v1/notification-channels/"+hook.ID, map[string]any{"name": "Hook 2", "type": "webhook"}, http.StatusOK, &hook)
	if hook.Name != "Hook 2" || hook.To != "a.example.com" || !hook.HasSecret {
		t.Errorf("after a new name: %+v", hook)
	}
	call(owner, http.MethodPut, "/v1/notification-channels/"+hook.ID, map[string]any{"name": "Hook 2", "type": "webhook", "url": "https://b.example.com/x"}, http.StatusOK, &hook)
	if hook.To != "b.example.com" || hook.HasSecret {
		t.Errorf("after a new address: %+v", hook)
	}
	call(owner, http.MethodDelete, "/v1/notification-channels/"+hook.ID, nil, http.StatusNoContent, nil)
	var stored int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM notification_channels WHERE spec::text LIKE '%signing-key%'`).Scan(&stored); err != nil || stored != 0 {
		t.Errorf("a key is stored in the clear (%d, %v)", stored, err)
	}
}
