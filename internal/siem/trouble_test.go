// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package siem

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// "delivery transport failed" sent an operator to the log, which said no more. Each cause that
// somebody can act on has its word now, and no word names the destination.
func TestAFailedDeliverySaysWhy(t *testing.T) {
	untrusted := httptest.NewTLSServer(http.NotFoundHandler())
	defer untrusted.Close()
	untrusted.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer slow.Close()
	defer close(release)
	answers := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_bulk") {
			_, _ = io.WriteString(w, `{"errors":true,"items":[]}`)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer answers.Close()
	for want, c := range map[Trouble]struct {
		preset Preset
		url    string
		client Doer
	}{
		TroubleCertificate: {PresetGeneric, untrusted.URL, http.DefaultClient},
		TroubleRefused:     {PresetGeneric, gone.URL, http.DefaultClient},
		TroubleName:        {PresetGeneric, "http://siem-secret.invalid/in", http.DefaultClient},
		TroubleTimeout:     {PresetGeneric, slow.URL, &http.Client{Timeout: 50 * time.Millisecond}},
		TroubleStatus:      {PresetGeneric, answers.URL, http.DefaultClient},
		TroubleReceipt:     {PresetElastic, answers.URL + "/events/_bulk", http.DefaultClient},
	} {
		err := NewHTTPSender(c.preset, c.url, "token", AuthSchemeDefault, "application/json", c.client).Send(t.Context(), []byte("{}"))
		var failed *SendError
		if !errors.As(err, &failed) || failed.Trouble != want || want == TroubleStatus && failed.Status != http.StatusForbidden {
			t.Errorf("%s: %v", want, err)
			continue
		}
		if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "siem-secret") {
			t.Errorf("%s names the destination: %v", want, err)
		}
	}
}

type scriptedSender []error

func (s *scriptedSender) Send(context.Context, []byte) error {
	next := (*s)[0]
	*s = (*s)[1:]
	return next
}

func TestTheForwarderRemembersSinceWhenItFails(t *testing.T) {
	formatter, _ := NewFormatter("ecs")
	refused, denied := &SendError{Trouble: TroubleRefused}, &SendError{Trouble: TroubleStatus, Status: 401}
	fw := NewForwarder(formatter, &scriptedSender{refused, denied, nil}, Config{RetryBackoff: time.Millisecond}, slog.New(slog.DiscardHandler))
	if fw.Failing() != nil {
		t.Fatal("nothing has failed yet")
	}
	fw.note(refused)
	first := fw.Failing()
	fw.note(denied)
	if now := fw.Failing(); now == nil || now.Status != 401 || !now.Since.Equal(first.Since) {
		t.Fatalf("after two failures: %+v, the first was %+v", now, first)
	}
	if err := fw.Deliver(t.Context(), Event{Action: "x"}); err != nil {
		t.Fatal(err)
	}
	if fw.Failing() != nil {
		t.Fatal("a delivery that succeeded ends the trouble")
	}
}
