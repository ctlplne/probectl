// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRolloutCreateExecutableFlagFillsTheBodyObject(t *testing.T) {
	amd, arm := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	var got map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/rollouts" || json.Unmarshal(raw, &got) != nil {
			t.Errorf("unexpected request %s %s: %s", r.Method, r.URL.Path, raw)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"rollout-1"}`))
	}))
	defer server.Close()
	env := map[string]string{"PROBECTL_API_URL": server.URL, "PROBECTL_API_TOKEN": "t"}
	run := func(args ...string) (int, string) {
		var out, errb bytes.Buffer
		code := RunWithStdin(append([]string{"--json", "rollout", "create"}, args...),
			func(k string) string { return env[k] }, strings.NewReader(""), &out, &errb)
		return code, errb.String()
	}
	if code, stderr := run("--body", `{"version":"v0.2.1"}`, "--executable", "linux/amd64="+amd, "--executable", "linux/arm64="+arm); code != 0 {
		t.Fatalf("rollout create --executable: exit %d: %s", code, stderr)
	}
	executables, _ := got["executables"].(map[string]any)
	if got["version"] != "v0.2.1" || len(executables) != 2 || executables["linux/amd64"] != amd || executables["linux/arm64"] != arm {
		t.Fatalf("the flags did not fill body.executables next to the given body: %v", got)
	}
	got = nil
	for name, args := range map[string][]string{
		"a platform given twice":       {"--executable", "linux/amd64=" + amd, "--executable", "linux/amd64=" + arm},
		"a platform the body also set": {"--body", `{"executables":{"linux/amd64":"` + arm + `"}}`, "--executable", "linux/amd64=" + amd},
		"a non-object body field":      {"--body", `{"executables":"x"}`, "--executable", "linux/amd64=" + amd},
		"a value without a platform":   {"--executable", amd},
	} {
		if code, _ := run(args...); code != 2 || got != nil {
			t.Fatalf("%s: exit %d, request sent=%v; want a refusal before any request", name, code, got != nil)
		}
	}
}
