// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCostBillCheckSendsTheExportAndPrintsBothSides(t *testing.T) {
	const export = "lineItem/UsageType,lineItem/UsageAmount\nDataTransfer-Out-Bytes,300\n"
	var sent []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Bill string `json:"bill"`
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/cost/bill-check" || json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		sent = append(sent, body.Bill)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"provider":"aws","month":"2026-11","currency":"EUR","lines":8,"network_lines":3,"other_month_lines":0,
			"measured_from":"2026-11-01T00:00:00Z","measured_until":"2026-11-30T23:00:00Z","zones_mapped":true,
			"classes":[{"class":"internet_egress","billed_gb":300,"billed_cost":27,"measured_gb":280.5,"measured_cost":25.24,"difference_gb":19.5},
				{"class":"inter_az","billed_gb":500,"billed_cost":5,"measured_gb":250,"measured_cost":2.5,"difference_gb":250,"difference_cost":2.5,"both_ends_billed":true}],
			"unmatched":[{"name":"edge \u001b[31mCDN\u001b[0m end","gb":40,"cost":3.4}]}`)
	}))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	plain, packed := filepath.Join(dir, "bill.csv"), filepath.Join(dir, "bill.csv.gz")
	var zipped bytes.Buffer
	writer := gzip.NewWriter(&zipped)
	_, _ = writer.Write([]byte(export))
	_ = writer.Close()
	for path, content := range map[string][]byte{plain: []byte(export), packed: zipped.Bytes()} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := func(key string) string {
		return map[string]string{"PROBECTL_API_URL": server.URL, "PROBECTL_API_TOKEN": "test-only-placeholder"}[key]
	}
	for _, source := range []string{plain, packed, "-"} {
		var out, errOut bytes.Buffer
		if code := RunWithStdin([]string{"cost", "bill-check", source}, env, strings.NewReader(export), &out, &errOut); code != 0 {
			t.Fatalf("%s: exit %d: %s", source, code, errOut.String())
		}
		for _, want := range []string{"AWS bill for 2026-11: 8 usage lines, 3 for network traffic", "2026-11-01 00:00", "BILLED EUR", "internet_egress", "+19.5", "25.24", "+2.50", "AWS bills a transfer between zones at both ends", "Not compared: edge"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: output lacks %q:\n%s", source, want, out.String())
			}
		}
		assertNoRawControl(t, source, out.String())
	}
	if len(sent) != 3 || sent[0] != export || sent[1] != export || sent[2] != export {
		t.Fatalf("the export was not sent as the provider wrote it: %q", sent)
	}

	var out, errOut bytes.Buffer
	if code := RunWithStdin([]string{"cost", "bill-check"}, env, strings.NewReader(""), &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "usage: probectl cost bill-check") {
		t.Fatalf("no file: exit %d, %q", code, errOut.String())
	}
	if code := RunWithStdin([]string{"cost", "bill-check", filepath.Join(dir, "absent.csv")}, env, strings.NewReader(""), &out, &errOut); code != 1 {
		t.Fatalf("an absent file: exit %d", code)
	}
	if len(sent) != 3 {
		t.Fatal("a refused command reached the server")
	}
}
