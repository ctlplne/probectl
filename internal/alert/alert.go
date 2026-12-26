// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"encoding/json"
	"time"
)

// State is the lifecycle state carried by a notification.
type State string

const (
	StateFiring   State = "firing"
	StateResolved State = "resolved"
)

// Alert is a fired (or resolved) alert for one rule + series.
type Alert struct {
	RuleID     string
	RuleName   string
	TenantID   string
	State      State
	Severity   Severity
	Metric     string
	Labels     map[string]string
	Value      float64
	Threshold  float64
	Comparison Comparison
	Reason     string
	At         time.Time
	// About names the subject for a reader; a webhook payload does not carry it.
	About About `json:"-"`
	// Test and Places are set in a message to people about a test, which speaks for every agent that measures it.
	Test   string  `json:"-"`
	Places *Places `json:"-"`
	// wasTold says of an alert that is over that people had heard of it.
	wasTold bool
	// Incident is set in a message about an incident, which is not the word of one rule.
	Incident *IncidentNews `json:"-"`
	// Internal incident routing only. A wire payload cannot nominate a parent
	// or supply suppression authority, and channels expose no source references.
	Dependency              *DependencyDecision `json:"-"`
	sourceIncidentPublished bool
}

// IncidentNews is what a message about an incident says beyond what is wrong.
type IncidentNews struct {
	Began time.Time
	Over  time.Time // when it ended
	// BeganAs is what it was called in the beginning, if that was something else.
	BeganAs string
	// Told is the severity in which this channel heard of it before.
	Told Severity
	// Again says that the channel was told that it is over, and it is not.
	Again bool
}

// WebhookPayloadVersion identifies the outbound webhook schema.
const WebhookPayloadVersion = "probectl.alert.v1"

// ruleRef is the rule identity embedded in a webhook payload.
type ruleRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// WebhookPayload is the JSON document POSTed to a webhook channel — the stable
// outbound contract (signed with HMAC-SHA256 in the X-Probectl-Signature header
// when the channel has a secret).
type WebhookPayload struct {
	Brand        string            `json:"brand,omitempty"`
	PoweredBy    string            `json:"powered_by,omitempty"`
	PoweredByURL string            `json:"powered_by_url,omitempty"`
	Version      string            `json:"version"`
	State        string            `json:"state"`
	Rule         ruleRef           `json:"rule"`
	TenantID     string            `json:"tenant_id"`
	Severity     string            `json:"severity"`
	Metric       string            `json:"metric"`
	Labels       map[string]string `json:"labels,omitempty"`
	Value        float64           `json:"value"`
	Threshold    float64           `json:"threshold,omitempty"`
	Comparison   string            `json:"comparison,omitempty"`
	Reason       string            `json:"reason"`
	FiredAt      string            `json:"fired_at"`
}

// Payload renders the alert as its webhook schema.
func (a Alert) Payload() WebhookPayload {
	return WebhookPayload{
		Version:    WebhookPayloadVersion,
		State:      string(a.State),
		Rule:       ruleRef{ID: a.RuleID, Name: a.RuleName},
		TenantID:   a.TenantID,
		Severity:   string(a.Severity),
		Metric:     a.Metric,
		Labels:     a.Labels,
		Value:      a.Value,
		Threshold:  a.Threshold,
		Comparison: string(a.Comparison),
		Reason:     a.Reason,
		FiredAt:    a.At.UTC().Format(time.RFC3339),
	}
}

// Keep ordinary numeric webhook payloads byte-compatible, including zero.
// Exact saved-flow evidence is opened using the tenant-scoped receipt API.
func (p WebhookPayload) MarshalJSON() ([]byte, error) {
	type plain WebhookPayload
	if p.Metric != SeasonalFlowMetric {
		return json.Marshal(plain(p))
	}
	return json.Marshal(struct {
		plain
		Value *float64 `json:"value,omitempty"`
	}{plain: plain(p)})
}
