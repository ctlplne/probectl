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
	"errors"
	"fmt"
	"html"
	"io"
	"mime/quotedprintable"
	"net/http"
	neturl "net/url"
	"strings"

	"github.com/ctlplne/probectl/internal/branding"
	"github.com/ctlplne/probectl/internal/crypto"
)

// Message is something to read that asks for nothing: the summary of a week.
type Message struct {
	TenantID string           `json:"tenant_id"`
	Kind     string           `json:"kind"`
	Subject  string           `json:"subject"`
	Lead     string           `json:"lead"`
	Sections []MessageSection `json:"sections"`
	// Link opens what the message is about in the console.
	Link string `json:"link,omitempty"`
}

// MessageSection is a heading with lines under it, or with a word on why there are none.
type MessageSection struct {
	Title string        `json:"title"`
	Lines []MessageLine `json:"lines"`
	Note  string        `json:"note,omitempty"`
}

// MessageLine names something and says one thing about it. Bad marks what deserves a look.
type MessageLine struct {
	Text  string `json:"text"`
	Value string `json:"value"`
	Bad   bool   `json:"bad,omitempty"`
}

// ErrNoReader means that a channel wakes somebody up and is no place for something to read.
var ErrNoReader = errors.New("alert: a pager takes alerts only")

// SendMessage delivers a message to one channel of a tenant.
func (n *Notifier) SendMessage(ctx context.Context, tenantID string, spec ChannelSpec, m Message) error {
	if tenantID == "" || m.TenantID != tenantID {
		return errors.New("alert: a message belongs to the tenant of its channel")
	}
	if n.deps.Brand != nil {
		ctx = branding.WithOutput(ctx, n.deps.Brand(ctx, tenantID))
	}
	channel, err := n.build(ctx, tenantID, spec)
	if err != nil {
		return err
	}
	switch c := channel.(type) {
	case *EmailChannel:
		return c.sendMessage(ctx, " "+m.Subject, m)
	case *WebhookChannel:
		return c.postJSON(ctx, m)
	case *integrationChannel:
		switch c.kind {
		case ChannelSlack:
			return c.post(ctx, c.url, nil, map[string]any{"text": slackEscape(m.text("*") + attributionSuffix(ctx)), "unfurl_links": false, "unfurl_media": false})
		case ChannelTeams:
			return c.post(ctx, c.url, nil, teamsCard(ctx, m.blocks(), m.Link))
		}
	}
	return ErrNoReader
}

// slackEscape keeps a name in a message from being read as a mention or a link.
func slackEscape(text string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
}

// text is the message for a reader of plain text. The mark goes around headings.
func (m Message) text(mark string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s%s%s\n", mark, m.Subject, mark)
	if m.Lead != "" {
		fmt.Fprintf(&b, "\n%s\n", m.Lead)
	}
	for _, section := range m.Sections {
		b.WriteString("\n")
		if section.Title != "" {
			fmt.Fprintf(&b, "%s%s%s\n", mark, section.Title, mark)
		}
		for _, line := range section.Lines {
			fmt.Fprintf(&b, "- %s: %s\n", line.Text, line.Value)
		}
		if section.Note != "" {
			b.WriteString(section.Note + "\n")
		}
	}
	if m.Link != "" {
		fmt.Fprintf(&b, "\nOpen it: %s\n", m.Link)
	}
	return b.String()
}

// blocks is the message as the body of a Teams card.
func (m Message) blocks() []map[string]any {
	out := []map[string]any{teamsText(m.Subject, "Bolder", "Default"), teamsText(m.Lead, "Default", "Default")}
	for _, section := range m.Sections {
		out = append(out, teamsText(section.Title, "Bolder", "Default"))
		for _, line := range section.Lines {
			color := "Default"
			if line.Bad {
				color = "Attention"
			}
			out = append(out, teamsText(line.Text+": "+line.Value, "Default", color))
		}
		if section.Note != "" {
			out = append(out, teamsText(section.Note, "Default", "Default"))
		}
	}
	return out
}

func (e *EmailChannel) sendMessage(ctx context.Context, subject string, m Message) error {
	if e.sender == nil {
		return ErrNoMail
	}
	brand := branding.Output(ctx)
	subject = "[" + brand.DisplayName() + "]" + subject
	text := m.text("")
	if brand.Customer != nil {
		text = brandedMailText(brand.CustomerName(), text)
	}
	sender, ok := e.sender.(*SMTPSender)
	if !ok {
		return e.sender.Send(ctx, e.recipients, subject, text)
	}
	return sender.send(ctx, e.recipients, func(target io.Writer) error {
		if err := sender.writeHeaders(target, e.recipients, subject); err != nil {
			return err
		}
		return writeAlternatives(target, text, m.html(brand))
	})
}

// writeAlternatives writes the same message twice, for readers of plain text and of HTML.
func writeAlternatives(target io.Writer, text, markup string) error {
	boundary, err := crypto.UUIDv4()
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(target, "Content-Type: multipart/alternative; boundary=\"%s\"\r\n\r\n", boundary); err != nil {
		return err
	}
	for _, part := range []struct{ mediaType, body string }{{"text/plain", text}, {"text/html", markup}} {
		if _, err := fmt.Fprintf(target, "--%s\r\nContent-Type: %s; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary, part.mediaType); err != nil {
			return err
		}
		encoded := quotedprintable.NewWriter(target)
		if _, err := io.WriteString(encoded, part.body); err != nil {
			return err
		}
		if err := encoded.Close(); err != nil {
			return err
		}
		if _, err := io.WriteString(target, "\r\n"); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(target, "--%s--\r\n", boundary)
	return err
}

// html is the message for a mail reader. Mail programs know inline styles and tables, and
// little else. Every word of it is escaped: names come from the network.
func (m Message) html(brand branding.Branding) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><html><body style="margin:0;padding:24px;background-color:#f4f2ee;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:15px;line-height:1.5;color:#231b16">` +
		`<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center"><table role="presentation" width="640" cellpadding="0" cellspacing="0" style="max-width:640px;width:100%;background-color:#fffefa;border:1px solid #ddd8d0;border-radius:10px"><tr><td style="padding:24px">`)
	badge, foot := "", `<p style="margin:24px 0 0;font-size:13px"><a href="`+branding.AttributionURL+`" style="color:#6a6058">`+branding.Attribution+`</a></p>`
	if brand.Customer != nil {
		badge, foot = " "+attributionBadge, "" // under a customer's name the attribution stands beside it
	}
	fmt.Fprintf(&b, `<p style="margin:0 0 4px;color:#6a6058;font-size:13px">%s%s</p><h1 style="margin:0 0 12px;font-size:20px">%s</h1><p style="margin:0">%s</p>`,
		html.EscapeString(brand.DisplayName()), badge, html.EscapeString(m.Subject), html.EscapeString(m.Lead))
	for _, section := range m.Sections {
		if section.Title != "" {
			fmt.Fprintf(&b, `<h2 style="margin:24px 0 8px;font-size:16px">%s</h2>`, html.EscapeString(section.Title))
		}
		if len(section.Lines) > 0 {
			b.WriteString(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse">`)
			for _, line := range section.Lines {
				style := ""
				if line.Bad {
					style = "color:#a4262c;font-weight:600;"
				}
				fmt.Fprintf(&b, `<tr><td style="padding:6px 8px 6px 0;border-top:1px solid #e8e4dc">%s</td><td align="right" style="%spadding:6px 0;border-top:1px solid #e8e4dc;white-space:nowrap">%s</td></tr>`,
					html.EscapeString(line.Text), style, html.EscapeString(line.Value))
			}
			b.WriteString(`</table>`)
		}
		if section.Note != "" {
			fmt.Fprintf(&b, `<p style="margin:8px 0 0;color:#6a6058">%s</p>`, html.EscapeString(section.Note))
		}
	}
	if m.Link != "" {
		fmt.Fprintf(&b, `<p style="margin:24px 0 0"><a href="%s" style="color:#fffefa;background-color:#231b16;padding:8px 16px;border-radius:8px;text-decoration:none">Open it</a></p>`, html.EscapeString(m.Link))
	}
	b.WriteString(foot + `</td></tr></table></td></tr></table></body></html>`)
	return b.String()
}

// postJSON sends a body the way a webhook receiver knows it, signed when the channel has a secret.
func (w *WebhookChannel) postJSON(ctx context.Context, payload any) error {
	// Guardrail 12: a webhook destination is tenant-controlled, so it must be
	// HTTPS. A plaintext http:// endpoint is refused (the SSRF-guarded dialer
	// additionally blocks loopback/private/metadata addresses at connect time).
	if u, perr := neturl.Parse(w.url); perr != nil || !strings.EqualFold(u.Scheme, "https") {
		return errors.New("webhook: url must be https")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return transportError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "probectl-alerting")
	if w.secret != "" {
		// HMAC via internal/crypto (FIPS-swappable; never a direct crypto/hmac).
		req.Header.Set(SignatureHeader, "sha256="+hex.EncodeToString(crypto.Sign([]byte(w.secret), body)))
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook: %w", transportError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &StatusError{Channel: "webhook", Status: resp.StatusCode}
	}
	return nil
}
