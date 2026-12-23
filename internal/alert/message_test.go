// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/branding"
)

type keptRequest struct {
	header http.Header
	body   string
}

func (k *keptRequest) Do(r *http.Request) (*http.Response, error) {
	raw, err := io.ReadAll(r.Body)
	k.header, k.body = r.Header, string(raw)
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, err
}

func summaryMessage() Message {
	return Message{TenantID: "t1", Kind: "summary", Subject: "Your network this week", Lead: "2 incidents, all over.", Sections: []MessageSection{
		{Title: "What went wrong", Lines: []MessageLine{{Text: `<!channel> & "co" on <b>shop</b>`, Value: "still open", Bad: true}}, Note: "And 3 more."},
	}}
}

// Names come from the network. No channel may read one as a mention, a link or markup.
func TestAMessageShowsNamesAsTheyAre(t *testing.T) {
	kept := &keptRequest{}
	n := NewNotifier(ChannelDeps{HTTPClient: kept}, nil)
	send := func(spec ChannelSpec) map[string]any {
		t.Helper()
		if err := n.SendMessage(t.Context(), "t1", spec, summaryMessage()); err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(kept.body), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	text, _ := send(ChannelSpec{Type: ChannelSlack, URL: "https://hooks.example.com/x"})["text"].(string)
	if !strings.Contains(text, "&lt;!channel&gt; &amp; ") || strings.ContainsAny(text, "<>") || !strings.Contains(text, "*What went wrong*") {
		t.Errorf("Slack was sent %q", text)
	}
	send(ChannelSpec{Type: ChannelTeams, URL: "https://hooks.example.com/x"})
	if !strings.Contains(kept.body, `"color":"Attention"`) || strings.Contains(kept.body, `"type":"TextBlock","text":"<`) {
		t.Errorf("Teams was sent %s", kept.body)
	}
	hook := send(ChannelSpec{Type: "webhook", URL: "https://hooks.example.com/x", Secret: "s"})
	if hook["kind"] != "summary" || hook["tenant_id"] != "t1" || !strings.HasPrefix(kept.header.Get(SignatureHeader), "sha256=") {
		t.Errorf("the webhook was sent %v", hook)
	}
	markup := summaryMessage().html(branding.Output(t.Context()))
	if strings.Contains(markup, "<b>") || !strings.Contains(markup, "&lt;b&gt;shop&lt;/b&gt;") || !strings.Contains(markup, branding.Attribution) {
		t.Errorf("the mail holds a name as markup: %s", markup)
	}
}

func TestAMessageGoesToItsTenantAndToReaders(t *testing.T) {
	n := NewNotifier(ChannelDeps{HTTPClient: &keptRequest{}}, nil)
	if err := n.SendMessage(t.Context(), "t2", ChannelSpec{Type: ChannelSlack, URL: "https://hooks.example.com/x"}, summaryMessage()); err == nil {
		t.Error("a message went to another tenant's channel")
	}
	if err := n.SendMessage(t.Context(), "t1", ChannelSpec{Type: ChannelPagerDuty, Secret: "k"}, summaryMessage()); !errors.Is(err, ErrNoReader) {
		t.Errorf("a pager was sent a summary: %v", err)
	}
	if err := n.SendMessage(t.Context(), "t1", ChannelSpec{Type: "email", Recipients: []string{"a@example.com"}}, summaryMessage()); !errors.Is(err, ErrNoMail) {
		t.Errorf("without a mail server: %v", err)
	}
}
