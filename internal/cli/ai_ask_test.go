// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A question had to be written as a JSON body, and "probectl ai ask What is wrong right now?" ended with
// "unexpected args" (DPR-1346).
func TestAQuestionInPlainWordsGetsAnAnswerInPlainWords(t *testing.T) {
	var asked map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&asked); err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"question":"q","root_cause":"1 incident is open: \"Connection trouble at probe-b\".","confidence":"high","model":"builtin",
			"findings":[{"statement":"\"CRM\" answers, but badly."}],"evidence":[{"id":"E1"},{"id":"E2"}]}`))
	}))
	t.Cleanup(server.Close)
	run := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := runCLI(args, func(key string) string {
			if key == "PROBECTL_API_URL" {
				return server.URL
			}
			return ""
		}, &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	const want = `1 incident is open: "Connection trouble at probe-b".

  - "CRM" answers, but badly.

How sure: high. Answered by builtin from 2 sources; --json before "ai" shows them.
`
	for _, args := range [][]string{{"What is wrong right now?"}, {"What", "is", "wrong", "right", "now?"}} {
		code, out, errs := run(append([]string{"ai", "ask"}, args...)...)
		if code != 0 || out != want || asked["question"] != "What is wrong right now?" {
			t.Errorf("%q: exit %d, asked %q, said\n%s%s", args, code, asked["question"], out, errs)
		}
	}
	if code, out, _ := run("--json", "ai", "ask", "Why?"); code != 0 || !strings.Contains(out, `"evidence"`) || asked["question"] != "Why?" {
		t.Errorf("--json: exit %d, asked %q, said %s", code, asked["question"], out)
	}
	if code, out, errs := run("ai", "ask", "--handoff", "Why?"); code != 0 || !strings.Contains(out, "# probectl Ask investigation handoff") || asked["question"] != "Why?" {
		t.Errorf("--handoff: exit %d %s%s", code, out, errs)
	}
	if code, _, errs := run("ai", "ask", "Why?", "--handoff"); code != 2 || !strings.Contains(errs, "put --handoff before the question") {
		t.Errorf("an option after the question: exit %d %s", code, errs)
	}
}
