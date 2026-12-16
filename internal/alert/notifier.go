// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/ctlplne/probectl/internal/branding"
)

// ChannelDeps are the shared dependencies a rule's channels are built from (an
// HTTP client for webhooks, a mail sender for email). They are configured once.
type ChannelDeps struct {
	HTTPClient Doer
	Mail       MailSender
	Brand      branding.Lookup
	// InternalClient, when set, returns the client for a destination the
	// rule's tenant approved as internal (nil when it approved none for that
	// URL, so the default guarded client applies). It reads the tenant's own
	// list; an error fails the channel closed.
	InternalClient func(ctx context.Context, tenantID, rawURL string) (Doer, error)
}

// Notifier fans an alert out to every channel on a rule. A channel that fails to
// build or deliver is logged and skipped — one bad channel never blocks the
// others (graceful degradation).
type Notifier struct {
	deps ChannelDeps
	log  *slog.Logger
}

// NewNotifier builds a Notifier.
func NewNotifier(deps ChannelDeps, log *slog.Logger) *Notifier {
	if log == nil {
		log = slog.Default()
	}
	return &Notifier{deps: deps, log: log}
}

// Deliver sends a to each of rule's channels. It returns the number of
// successful deliveries.
func (n *Notifier) Deliver(ctx context.Context, rule Rule, a Alert) int {
	if n.deps.Brand != nil && len(rule.Channels) != 0 && rule.TenantID != "" && rule.TenantID == a.TenantID {
		ctx = branding.WithOutput(ctx, n.deps.Brand(ctx, a.TenantID))
	}
	delivered := 0
	for i, spec := range rule.Channels {
		ch, err := n.build(ctx, rule.TenantID, spec)
		if err != nil {
			n.log.Warn("alert channel unavailable; skipping",
				"rule", rule.Name, "channel_index", i, "type", spec.Type, "error", err)
			continue
		}
		if err := ch.Notify(ctx, a); err != nil {
			n.log.Warn("alert delivery failed; skipping",
				"rule", rule.Name, "type", ch.Type(), "error", err)
			continue
		}
		delivered++
	}
	return delivered
}

func (n *Notifier) build(ctx context.Context, tenantID string, spec ChannelSpec) (Channel, error) {
	client := n.deps.HTTPClient
	if n.deps.InternalClient != nil && spec.URL != "" && tenantID != "" {
		internal, err := n.deps.InternalClient(ctx, tenantID, spec.URL)
		if err != nil {
			return nil, err
		}
		if internal != nil {
			client = internal
		}
	}
	switch spec.Type {
	case "webhook":
		return NewWebhookChannel(spec.URL, spec.Secret, client), nil
	case "email":
		if n.deps.Mail == nil {
			return nil, fmt.Errorf("email channel requested but no mail sender is configured")
		}
		return NewEmailChannel(spec.Recipients, n.deps.Mail), nil
	case ChannelSlack, ChannelTeams, ChannelPagerDuty, ChannelOpsgenie:
		return NewIntegrationChannel(spec.Type, spec.URL, spec.Secret, client)
	default:
		return nil, fmt.Errorf("unknown channel type %q", spec.Type)
	}
}
