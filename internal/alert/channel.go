// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"time"
	"unicode"

	"github.com/ctlplne/probectl/internal/branding"
	"github.com/ctlplne/probectl/internal/crypto"
)

// Channel is a notification destination.
type Channel interface {
	Type() string
	Notify(ctx context.Context, a Alert) error
}

// Doer is the subset of *http.Client the webhook channel needs (injectable).
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// SignatureHeader carries the HMAC-SHA256 signature of the webhook body so the
// receiver can verify the sender (provider HMAC; receivers verify, CONTRIBUTING.md).
const SignatureHeader = "X-Probectl-Signature"

// WebhookChannel POSTs the alert payload to an HTTPS endpoint, optionally signed.
type WebhookChannel struct {
	url    string
	secret string
	client Doer
}

// NewWebhookChannel builds a webhook channel. A nil client uses the SSRF-guarded
// HTTPS client (TLS validation on per guardrail 12, and the dialer refuses
// loopback/link-local/metadata/private destinations), because the webhook URL
// is tenant-controlled.
func NewWebhookChannel(url, secret string, client Doer) *WebhookChannel {
	if client == nil {
		client = crypto.RememberReceivers(crypto.GuardedHTTPClient(10 * time.Second))
	}
	return &WebhookChannel{url: url, secret: secret, client: client}
}

func (w *WebhookChannel) Type() string { return "webhook" }

func (w *WebhookChannel) Notify(ctx context.Context, a Alert) error {
	payload := a.Payload()
	if brand := branding.Output(ctx); brand.Customer != nil {
		payload.Brand = brand.DisplayName()
		payload.PoweredBy = branding.Attribution
		payload.PoweredByURL = branding.AttributionURL
	}
	return w.postJSON(ctx, payload)
}

// MailSender sends email with a plaintext body. The SMTP sender can add a
// branded HTML alternative to tenant alert mail.
type MailSender interface {
	Send(ctx context.Context, to []string, subject, body string) error
}

// EmailChannel notifies a set of recipients via a MailSender.
type EmailChannel struct {
	recipients []string
	sender     MailSender
}

// NewEmailChannel builds an email channel.
func NewEmailChannel(recipients []string, sender MailSender) *EmailChannel {
	return &EmailChannel{recipients: recipients, sender: sender}
}

func (e *EmailChannel) Type() string { return "email" }

func (e *EmailChannel) Notify(ctx context.Context, a Alert) error {
	if e.sender == nil {
		return fmt.Errorf("email channel has no configured mail sender")
	}
	tag := string(a.Severity)
	if a.State == StateResolved {
		tag = "resolved"
	}
	said := headline(a)
	subject := said
	if strings.HasPrefix(a.RuleID, "incident-") && len(said) > maxMailSubject {
		// Its title says what is wrong. The text goes on with the cause.
		title := a
		title.Reason = ""
		subject = headline(title)
	}
	return e.sendMessage(ctx, "["+tag+"] "+truncate(subject, maxMailSubject), Message{
		Subject: said, Sections: []MessageSection{{Lines: facts(a)}}, Link: a.About.Link,
	})
}

// maxMailSubject keeps a long answer of a test out of the subject line.
const maxMailSubject = 160

// SMTPTLSMode selects how the SMTP connection is secured. There is no
// plaintext mode: alert mail carries incident detail, and a mail transport
// without channel security fails closed (docs/guardrails.md G7-12).
type SMTPTLSMode string

const (
	// SMTPStartTLS dials plain TCP and REQUIRES the server to advertise
	// STARTTLS before any credential or message byte is sent (ports 587/25).
	SMTPStartTLS SMTPTLSMode = "starttls"
	// SMTPImplicitTLS speaks TLS from the first byte (SMTPS, port 465).
	SMTPImplicitTLS SMTPTLSMode = "implicit"
)

// SMTPSender delivers mail over a TLS-secured SMTP session. Certificate
// validation is always on; the TLS policy comes from internal/crypto.
type SMTPSender struct {
	addr    string // host:port
	from    string
	auth    smtp.Auth
	mode    SMTPTLSMode
	tlsBase *tls.Config
}

// NewSMTPSender builds an SMTP-backed MailSender. A nil tlsBase uses the
// hardened third-party client policy from internal/crypto (TLS 1.2 floor,
// certificate validation on); tests inject a config carrying their test CA.
func NewSMTPSender(addr, from string, auth smtp.Auth, mode SMTPTLSMode, tlsBase *tls.Config) *SMTPSender {
	if tlsBase == nil {
		tlsBase = crypto.HardenedClientTLSConfig()
	}
	if mode == "" {
		mode = SMTPStartTLS
	}
	return &SMTPSender{addr: addr, from: from, auth: auth, mode: mode, tlsBase: tlsBase}
}

// Send composes a minimal RFC 5322 message and delivers it over a session that
// is TLS-secured before authentication or content: implicit mode handshakes
// first; starttls mode refuses a server that does not offer STARTTLS.
// maxHeaderValue bounds a single header value. RFC 5322 allows 998 octets per
// line before folding; alert subjects are not the place to exercise that, and a
// rule name is a label rather than a document.
const maxHeaderValue = 400

// headerValue makes a string safe to place after "Name: " in a message header.
//
// DPR-243: it strips every control character, not just CR and LF. CR/LF are the
// injection vector — they terminate the header and let the next line be one the
// attacker chose — but NUL and the rest have no legitimate place in a header
// either, and an allowlist of "printable plus space" is a rule that stays true
// as this code changes. Runs of whitespace collapse so a stripped newline does
// not leave a ragged gap, and the result is bounded.
func headerValue(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	lastWasSpace := false
	for _, r := range v {
		switch {
		case r == '\r' || r == '\n' || r == '\t' || unicode.IsControl(r):
			// Collapse to a single space rather than deleting, so two tokens
			// separated only by a newline do not silently become one word.
			if !lastWasSpace {
				b.WriteRune(' ')
				lastWasSpace = true
			}
		case r == ' ':
			if !lastWasSpace {
				b.WriteRune(' ')
				lastWasSpace = true
			}
		default:
			b.WriteRune(r)
			lastWasSpace = false
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > maxHeaderValue {
		out = strings.TrimSpace(string([]rune(out)[:min(len([]rune(out)), maxHeaderValue)]))
	}
	return out
}

// encodedSubject sanitizes and then RFC 2047-encodes a subject, so a rule name
// in any language survives the trip while a rule name containing CRLF cannot
// forge a header. Sanitizing FIRST is deliberate: Q-encoding would also hide a
// newline, but only as a side effect of how mime.WordEncoder decides what needs
// encoding, and a security property should not rest on that.
func encodedSubject(subject string) string {
	return mime.QEncoding.Encode("utf-8", headerValue(subject))
}

func (s *SMTPSender) send(ctx context.Context, to []string, write func(io.Writer) error) error {
	if s.mode != SMTPStartTLS && s.mode != SMTPImplicitTLS {
		return fmt.Errorf("smtp: secure transport mode required")
	}
	host, _, err := net.SplitHostPort(s.addr)
	if err != nil {
		return fmt.Errorf("smtp: invalid address %q: %w", s.addr, err)
	}
	tlsCfg := s.tlsBase.Clone()
	tlsCfg.ServerName = host

	conn, err := crypto.DialReceiver(ctx, &net.Dialer{}, "tcp", s.addr)
	if err != nil {
		return fmt.Errorf("smtp: dial: %w", err)
	}
	baseConn := conn
	stop := context.AfterFunc(ctx, func() { _ = baseConn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if s.mode == SMTPImplicitTLS {
		conn = tls.Client(conn, tlsCfg)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp: handshake: %w", err)
	}
	defer func() { _ = c.Close() }()

	if s.mode == SMTPStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("the mail server %s offers no encryption (STARTTLS), and probectl sends nothing without it", s.addr)
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("smtp: starttls: %w", err)
		}
	}
	if s.auth != nil {
		if err := c.Auth(s.auth); err != nil {
			return fmt.Errorf("smtp: auth: %w", err)
		}
	}
	if err := c.Mail(s.from); err != nil {
		return fmt.Errorf("smtp: mail from: %w", err)
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return fmt.Errorf("smtp: rcpt %s: %w", rcpt, err)
		}
	}
	wc, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp: data: %w", err)
	}
	if err := write(wc); err != nil {
		// Closing DATA on a failed stream would accept an incomplete message.
		// Abort the connection instead; no terminating dot reaches the relay.
		return err
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp: close message: %w", err)
	}
	return c.Quit()
}

// Send delivers a plaintext mail.
func (s *SMTPSender) Send(ctx context.Context, to []string, subject, body string) error {
	return s.send(ctx, to, func(target io.Writer) error {
		if err := s.writeHeaders(target, to, subject); err != nil {
			return err
		}
		// The body needs no escaping for structure: Data() returns a
		// textproto.DotWriter, which dot-stuffs, so a "\r\n.\r\n" in the body cannot
		// end the DATA section early.
		_, err := io.WriteString(target, "Content-Type: text/plain; charset=utf-8\r\n\r\n"+body)
		return err
	})
}

// writeHeaders writes the headers that every mail has.
// DPR-243: every header value is sanitized. A header is CRLF-delimited, so a
// value carrying \r or \n does not corrupt the header — it ENDS it and starts
// another one the attacker chooses (Bcc:, Reply-To:, or a whole second body).
// The subject is built from the rule name, which is tenant-supplied free text
// arriving through the rule-create API, so this is untrusted input reaching a
// protocol control surface: exactly guardrail 12's "fetched content
// untrusted", one layer up.
func (s *SMTPSender) writeHeaders(target io.Writer, to []string, subject string) error {
	_, err := fmt.Fprintf(target, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\n",
		headerValue(s.from), headerValue(strings.Join(to, ", ")), encodedSubject(subject))
	return err
}
