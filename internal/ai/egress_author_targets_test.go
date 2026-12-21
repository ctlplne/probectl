// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/auth"
)

var maskToken = regexp.MustCompile(`\[[a-z]+:[0-9a-f]{32}\]`)

// echoRemote is a remote model that answers with every token its prompt held,
// as a model that can only refer to what it saw would, plus one token no
// prompt issued.
type echoRemote struct{ gotUser string }

func (e *echoRemote) Name() string       { return "fake:echo" }
func (e *echoRemote) RemoteEgress() bool { return true }
func (e *echoRemote) Endpoint() string   { return "https://api.example/v1" }
func (e *echoRemote) Complete(_ context.Context, _, user string) (string, error) {
	e.gotUser = user
	return `{"target":"` + strings.Join(maskToken.FindAllString(user, -1), " ") +
		` [host:00000000000000000000000000000000]"}`, nil
}

// FX-48 (F45): a remote model sees an authoring prompt masked, so it can name
// the caller's target only by its token. The reply names that host and
// address again, for this prompt only; a secret, an email and a token the
// prompt never issued stay as they are, and nothing more leaves.
func TestGatedAuthoringNamesTheTargetsItsPromptMasked(t *testing.T) {
	gate := NewEgressGate(allowTenants("t-yes"), func(context.Context, EgressEvent) error { return nil }, DefaultRedaction)
	inner := &echoRemote{}
	ctx := auth.WithPrincipal(context.Background(), &auth.Principal{TenantID: "t-yes"})
	prompt := "Watch https://payroll.example.test/login from 10.20.30.40, page ops-lead@redbank.example, token=hunter2secret"
	got, err := NewGatedCompleter(inner, gate).Complete(ctx, "sys", prompt)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"payroll.example.test", "10.20.30.40", "ops-lead@redbank.example", "hunter2secret"} {
		if strings.Contains(inner.gotUser, raw) {
			t.Fatalf("%q reached the remote model: %q", raw, inner.gotUser)
		}
	}
	for _, want := range []string{"payroll.example.test", "10.20.30.40", "[email:", "[secret:", "[host:00000000000000000000000000000000]"} {
		if !strings.Contains(got, want) {
			t.Fatalf("reply %q lacks %q", got, want)
		}
	}
	for _, masked := range []string{"ops-lead@redbank.example", "hunter2secret"} {
		if strings.Contains(got, masked) {
			t.Fatalf("a masked %q came back: %q", masked, got)
		}
	}
	// The adapter's own second pass leaves the gate's tokens alone, so the
	// model sees exactly the tokens the gate recorded.
	if again := redactTextForTenant(inner.gotUser, DefaultRedaction, "t-yes"); again != inner.gotUser {
		t.Fatalf("a second redaction pass changed the prompt:\n%q\n%q", inner.gotUser, again)
	}
	// The masks themselves are unchanged by recording them.
	if recorded, _ := gate.redactRecordingTargets(prompt, "t-yes"); recorded != gate.RedactForTenant(prompt, "t-yes") {
		t.Fatalf("recording changed the masked prompt: %q", recorded)
	}
}
