// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"sort"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/branding"
	"github.com/ctlplne/probectl/internal/crypto"
)

// Integration channel types a rule can send to directly, beside webhook and
// email. Each posts over the SSRF-guarded HTTPS client; its URL or key is
// tenant-supplied, and a key is sealed at rest like a webhook secret.
const (
	ChannelSlack     = "slack"
	ChannelTeams     = "teams"
	ChannelPagerDuty = "pagerduty"
	ChannelOpsgenie  = "opsgenie"
)

const (
	defaultPagerDutyURL = "https://events.pagerduty.com/v2/enqueue"
	defaultOpsgenieURL  = "https://api.opsgenie.com/v2/alerts"
)

// alertLines are what a chat or a pager shows: what happened, whose rule says so, and where to
// look. The mark goes around the first line.
func alertLines(ctx context.Context, a Alert, mark string) []string {
	icon := "🔴"
	if a.State == StateResolved {
		icon = "✅"
	}
	where := branding.Output(ctx).DisplayName()
	if Sentence(a) != "" { // otherwise the first line starts with the rule's name
		where += ", rule: " + a.RuleName
	}
	if a.Severity != "" {
		where += " (" + string(a.Severity) + ")"
	}
	if a.Places != nil && a.State == StateFiring {
		where += ", seen at " + a.Places.names()
	} else if a.Places == nil && a.About.Agent != "" {
		where += ", measured by " + a.About.Agent
	}
	if news := a.Incident; news != nil && !news.Over.IsZero() {
		where += ", over since " + clock(news.Over) + " after " + howLong(news.Over.Sub(news.Began))
	} else if news != nil && news.Again {
		where += ", again: it was over for a while"
	} else if news != nil && news.Told != "" {
		where += ", worse than before: it began at " + clock(news.Began)
		if news.BeganAs != a.RuleName {
			where += " as \"" + news.BeganAs + "\""
		}
	}
	lines := []string{icon + " " + mark + headline(a) + mark, where}
	if a.About.Link != "" {
		lines = append(lines, a.About.Link)
	}
	return lines
}

// alertTarget names what the alert is about from its bounded labels.
func alertTarget(a Alert) string {
	for _, key := range []string{"server_address", "device_name", "device", "agent_name", "test_id"} {
		if v := a.Labels[key]; v != "" {
			if port := a.Labels["if_name"]; port != "" {
				v += " " + port
			}
			return v
		}
	}
	return ""
}

// alertDedupKey is stable for one rule and one series, so a resolve closes
// exactly the page or alert its firing opened. An incident has one for each severity that a pager heard of, and a test one
// for all the agents that measure it.
func alertDedupKey(a Alert) string {
	if a.Test != "" {
		a.Labels = map[string]string{"test_id": a.Test}
	}
	keys := make([]string, 0, len(a.Labels))
	for k := range a.Labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(a.RuleID)
	if a.Incident != nil {
		told := a.Severity
		if a.State == StateResolved {
			told = a.Incident.Told // empty for one that a pager heard of before v0.7.15
		}
		if told != "" {
			b.WriteString("\x00severity=" + string(told))
		}
	}
	for _, k := range keys {
		b.WriteString("\x00" + k + "=" + a.Labels[k])
	}
	return "probectl-" + hex.EncodeToString(crypto.Hash([]byte(b.String())))[:32]
}

// integrationChannel is one Slack, Teams, PagerDuty or Opsgenie destination.
type integrationChannel struct {
	kind   string
	url    string
	secret string
	client Doer
}

// NewIntegrationChannel builds a Slack, Teams, PagerDuty or Opsgenie channel.
// A nil client uses the SSRF-guarded HTTPS client.
func NewIntegrationChannel(kind, url, secret string, client Doer) (Channel, error) {
	if client == nil {
		client = crypto.RememberReceivers(crypto.GuardedHTTPClient(10 * time.Second))
	}
	switch kind {
	case ChannelPagerDuty:
		if url == "" {
			url = defaultPagerDutyURL
		}
	case ChannelOpsgenie:
		if url == "" {
			url = defaultOpsgenieURL
		}
		url = strings.TrimRight(url, "/")
	case ChannelSlack, ChannelTeams:
	default:
		return nil, fmt.Errorf("unknown channel type %q", kind)
	}
	return &integrationChannel{kind: kind, url: url, secret: secret, client: client}, nil
}

func (c *integrationChannel) Type() string { return c.kind }

func (c *integrationChannel) Notify(ctx context.Context, a Alert) error {
	pager := c.kind == ChannelPagerDuty || c.kind == ChannelOpsgenie
	if pager && a.Incident != nil && a.Incident.Told != "" && a.State == StateFiring {
		// A pager does not ring again for something that it knows. So what it knows ends, and something worse begins.
		milder := a
		milder.State = StateResolved
		if err := c.send(ctx, milder); err != nil {
			return err
		}
	}
	return c.send(ctx, a)
}

func (c *integrationChannel) send(ctx context.Context, a Alert) error {
	switch c.kind {
	case ChannelSlack:
		return c.post(ctx, c.url, nil, slackMessage(ctx, a))
	case ChannelTeams:
		return c.post(ctx, c.url, nil, teamsMessage(ctx, a))
	case ChannelPagerDuty:
		return c.post(ctx, c.url, nil, pagerDutyEvent(ctx, c.secret, a))
	default: // opsgenie
		auth := map[string]string{"Authorization": "GenieKey " + c.secret}
		if a.State == StateResolved {
			closeURL := c.url + "/" + neturl.PathEscape(alertDedupKey(a)) + "/close?identifierType=alias"
			return c.post(ctx, closeURL, auth, map[string]any{"note": headline(a)})
		}
		return c.post(ctx, c.url, auth, map[string]any{
			"message": truncate(headline(a), 130), "alias": alertDedupKey(a),
			"priority": opsgeniePriority(a.Severity), "description": strings.Join(alertLines(ctx, a, ""), "\n") + attributionSuffix(ctx),
		})
	}
}

func attributionSuffix(ctx context.Context) string {
	if line := branding.Output(ctx).AttributionLine(); line != "" {
		return "\n" + line
	}
	return ""
}

func slackMessage(ctx context.Context, a Alert) map[string]any {
	text := slackEscape(strings.Join(alertLines(ctx, a, "*"), "\n") + attributionSuffix(ctx))
	return map[string]any{"text": text, "unfurl_links": false, "unfurl_media": false}
}

func teamsMessage(ctx context.Context, a Alert) map[string]any {
	var blocks []map[string]any
	for i, line := range alertLines(ctx, a, "") {
		if line == a.About.Link {
			break // the card has a button for it
		}
		weight := "Default"
		if i == 0 {
			weight = "Bolder"
		}
		blocks = append(blocks, teamsText(line, weight, "Default"))
	}
	return teamsCard(ctx, blocks, a.About.Link)
}

// teamsText is a line that is shown as it is: a TextBlock would read a name as Markdown.
func teamsText(text, weight, color string) map[string]any {
	return map[string]any{"type": "RichTextBlock", "inlines": []map[string]string{{"type": "TextRun", "text": text, "weight": weight, "color": color}}}
}

func teamsCard(ctx context.Context, blocks []map[string]any, link string) map[string]any {
	if line := branding.Output(ctx).AttributionLine(); line != "" {
		blocks = append(blocks, map[string]any{"type": "TextBlock", "text": "[" + branding.Attribution + "](" + branding.AttributionURL + ")", "wrap": true})
	}
	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard", "version": "1.2", "body": blocks,
	}
	if link != "" {
		card["actions"] = []map[string]string{{"type": "Action.OpenUrl", "title": "Open it", "url": link}}
	}
	return map[string]any{
		"type":        "message",
		"attachments": []map[string]any{{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}},
	}
}

func pagerDutyEvent(ctx context.Context, routingKey string, a Alert) map[string]any {
	event := map[string]any{"routing_key": routingKey, "dedup_key": alertDedupKey(a), "event_action": "trigger"}
	if a.State == StateResolved {
		event["event_action"] = "resolve"
		return event
	}
	if a.About.Link != "" {
		event["client"], event["client_url"] = branding.Output(ctx).DisplayName(), a.About.Link
	}
	payload := map[string]any{
		"summary": truncate(headline(a), 1024), "source": firstLabel(alertTarget(a), "probectl"),
		"severity": pagerDutySeverity(a.Severity), "custom_details": a.Labels,
	}
	event["payload"] = payload
	return event
}

func firstLabel(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func pagerDutySeverity(s Severity) string {
	switch s {
	case SeverityCritical:
		return "critical"
	case SeverityWarning:
		return "warning"
	default:
		return "info"
	}
}

func opsgeniePriority(s Severity) string {
	switch s {
	case SeverityCritical:
		return "P1"
	case SeverityWarning:
		return "P3"
	default:
		return "P5"
	}
}

func (c *integrationChannel) post(ctx context.Context, url string, headers map[string]string, body any) error {
	if u, err := neturl.Parse(url); err != nil || !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%s: url must be https", c.kind)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return transportError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "probectl-alerting")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", c.kind, transportError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &StatusError{Channel: c.kind, Status: resp.StatusCode}
	}
	return nil
}
