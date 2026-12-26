// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An edit names what it changes, and nothing else goes over the wire (DPR-1428).
func TestTestUpdateSendsWhatItsFlagsName(t *testing.T) {
	var sent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			body, _ := io.ReadAll(r.Body)
			sent = r.URL.Path + " " + string(body)
		}
		fmt.Fprint(w, `{"id":"t1","name":"shop","type":"http","target":"https://shop.example/","interval_seconds":20,"timeout_seconds":10,"enabled":true,"params":{"allow_private_targets":"true","method":"HEAD"}}`)
	}))
	t.Cleanup(server.Close)
	for _, tc := range []struct {
		args []string
		want string
		code int
	}{
		{[]string{"--target", "https://shop.example/a", "--interval=30"}, `/v1/tests/t1 {"interval_seconds":30,"target":"https://shop.example/a"}`, 0},
		{[]string{"--enabled=false", "--name", "Shop"}, `/v1/tests/t1 {"enabled":false,"name":"Shop"}`, 0},
		{[]string{"--param", "method=", "--param", "expect_status=200", "--timeout", "5"}, `/v1/tests/t1 {"params":{"allow_private_targets":"true","expect_status":"200"},"timeout_seconds":5}`, 0},
		{[]string{"--body", `{"interval_seconds":45}`}, `/v1/tests/t1 {"interval_seconds":45}`, 0},
		{[]string{"interval", "30"}, "", 2},
	} {
		sent = ""
		_, problems, code := run(t, server, append([]string{"test", "update", "t1"}, tc.args...)...)
		if code != tc.code || strings.TrimSpace(sent) != tc.want {
			t.Errorf("%q: code %d, sent %q, want %d and %q; it said %s", tc.args, code, sent, tc.code, tc.want, problems)
		}
	}
}

// A list used to end after 200 entries without a word, and --json left out what this version did not know.
func TestAListIsReadToItsEndWithAllItsFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") == "" {
			fmt.Fprint(w, `{"items":[{"id":"t1","name":"one","enabled":true,"health":{"state":"failing","agents_failing":2,"problem":"nothing listens there","last_error":"connection refused"}}],"next_cursor":"t1"}`)
			return
		}
		fmt.Fprint(w, `{"items":[{"id":"t2","name":"two","enabled":true,"health":{"state":"passing","since":"2026-12-26T15:00:00Z"}}]}`)
	}))
	t.Cleanup(server.Close)
	if table, problems, code := run(t, server, "test", "list"); code != 0 || !strings.Contains(table, "failing: nothing listens there") || !strings.Contains(table, "two") {
		t.Errorf("code %d: %s%s", code, table, problems)
	}
	whole, problems, code := run(t, server, "--json", "test", "list")
	if code != 0 {
		t.Fatalf("code %d: %s", code, problems)
	}
	var items []map[string]any
	if err := json.Unmarshal([]byte(whole), &items); err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0]["health"].(map[string]any)["agents_failing"] != 2.0 || items[1]["health"].(map[string]any)["since"] == nil {
		t.Errorf("--json gives %s, want both with all that the server says", whole)
	}
}

func TestTestTagKeepsTheTagsThatItDoesNotName(t *testing.T) {
	var sent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			body, _ := io.ReadAll(r.Body)
			sent = r.URL.Path + " " + strings.TrimSpace(string(body))
			fmt.Fprint(w, `{"tags":{"tier":"1","region":"north"}}`)
			return
		}
		fmt.Fprint(w, `{"items":[{"target_id":"t1","items":[{"key":"tier","value":"1","source":"manual"},{"key":"kind","value":"shop","source":"manual"},{"key":"owner","value":"x","source":"netbox"}]}]}`)
	}))
	t.Cleanup(server.Close)
	out, problems, code := run(t, server, "test", "tag", "t1", "region=north", "kind=")
	if code != 0 || sent != `/v1/tests/t1/tags {"tags":{"region":"north","tier":"1"}}` || out != "region=north\ntier=1\n" {
		t.Errorf("code %d, sent %s, said %q %s", code, sent, out, problems)
	}
	if _, _, code := run(t, server, "test", "tag", "t1", "north"); code != 2 {
		t.Errorf("a tag without a value ends with %d, want 2", code)
	}
}
