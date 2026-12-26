// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"slices"

	"github.com/ctlplne/probectl/internal/branding"
	"github.com/ctlplne/probectl/internal/crypto"
)

// ChannelDeps are the shared dependencies a rule's channels are built from (an
// HTTP client for webhooks, a mail sender for email). They are configured once.
type ChannelDeps struct {
	HTTPClient Doer
	Mail       MailSender
	Brand      branding.Lookup
	// About, when set, names what an alert is about: the test, the device and the agent of the
	// alert's own tenant, and where the console shows it.
	About func(ctx context.Context, a Alert) About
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
	return n.deliverTo(ctx, rule, a, func(ChannelSpec) bool { return true })
}

// deliverTo is Deliver for some of the rule's channels.
func (n *Notifier) deliverTo(ctx context.Context, rule Rule, a Alert, which func(ChannelSpec) bool) int {
	if !slices.ContainsFunc(rule.Channels, which) {
		return 0
	}
	if n.deps.Brand != nil && len(rule.Channels) != 0 && rule.TenantID != "" && rule.TenantID == a.TenantID {
		ctx = branding.WithOutput(ctx, n.deps.Brand(ctx, a.TenantID))
	}
	a = n.introduce(ctx, rule.Channels, a)
	delivered := 0
	for i, spec := range rule.Channels {
		if !which(spec) {
			continue
		}
		if err := n.send(ctx, rule.TenantID, spec, a); err != nil {
			n.log.Warn("alert delivery failed; skipping",
				"rule", rule.Name, "channel_index", i, "type", spec.Type, "error", err)
			continue
		}
		delivered++
	}
	return delivered
}

// introduce names what the alert is about, once for all channels of a rule.
func (n *Notifier) introduce(ctx context.Context, channels []ChannelSpec, a Alert) Alert {
	if n.deps.About != nil && len(channels) != 0 && a.About == (About{}) {
		a.About = n.deps.About(ctx, a)
	}
	return a
}

func (n *Notifier) send(ctx context.Context, tenantID string, spec ChannelSpec, a Alert) error {
	ch, err := n.build(ctx, tenantID, spec)
	if err != nil {
		return err
	}
	return ch.Notify(ctx, a)
}

// Send delivers one message to one channel of a tenant. The error may name the destination,
// which can hold a secret: show DeliveryProblem to people instead.
func (n *Notifier) Send(ctx context.Context, tenantID string, spec ChannelSpec, a Alert) error {
	if tenantID == "" || a.TenantID != tenantID {
		return errors.New("alert: a message belongs to the tenant of its channel")
	}
	if n.deps.Brand != nil {
		ctx = branding.WithOutput(ctx, n.deps.Brand(ctx, tenantID))
	}
	return n.send(ctx, tenantID, spec, n.introduce(ctx, []ChannelSpec{spec}, a))
}

// ErrNoMail means that the server has no way to send mail.
var ErrNoMail = errors.New("email channel requested but no mail sender is configured")

// StatusError is a receiver's refusal.
type StatusError struct {
	Channel string
	Status  int
}

func (e *StatusError) Error() string { return fmt.Sprintf("%s status %d", e.Channel, e.Status) }

// transportError is why a request got no answer, without the address it went to. The
// address of a webhook is its secret, and errors end up in logs.
func transportError(err error) error {
	var of *url.Error
	if errors.As(err, &of) {
		return of.Err
	}
	return err
}

// DeliveryProblem says in a few words why a message did not arrive, and never where it was
// going: an address can hold a secret.
func DeliveryProblem(err error) string {
	var refused *StatusError
	var name *net.DNSError
	var timeout net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrNoMail):
		return "this server is not set up to send mail"
	case errors.As(err, &refused):
		return fmt.Sprintf("the receiver answered with status %d", refused.Status)
	case errors.As(err, &name):
		return "the receiver's name does not resolve"
	case crypto.IsCertificateError(err):
		return "the receiver's certificate is not trusted"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "the receiver did not answer in time"
	default:
		return "the receiver could not be reached"
	}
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
			return nil, ErrNoMail
		}
		return NewEmailChannel(spec.Recipients, n.deps.Mail), nil
	case ChannelSlack, ChannelTeams, ChannelPagerDuty, ChannelOpsgenie:
		return NewIntegrationChannel(spec.Type, spec.URL, spec.Secret, client)
	default:
		return nil, fmt.Errorf("unknown channel type %q", spec.Type)
	}
}
