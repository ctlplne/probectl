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

	"github.com/ctlplne/probectl/internal/version"
)

type cliString string

func (s cliString) String() string { return string(s) }

// fakeAPI is a minimal stand-in for the control-plane /v1 API.
func fakeAPI(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/tests", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"id": "11111111-1111-1111-1111-111111111111", "name": "edge-dns", "type": "dns", "target": "1.1.1.1", "interval_seconds": 30, "enabled": true},
		}})
	})
	mux.HandleFunc("POST /v1/tests", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		body["id"] = "22222222-2222-2222-2222-222222222222"
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(body)
	})
	mux.HandleFunc("DELETE /v1/tests/{id}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/tests/{id}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "not_found", "message": "test not found"}})
	})
	mux.HandleFunc("GET /v1/tests/{id}/path", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"target": "1.1.1.1", "mode": "icmp", "hops": []any{}, "links": []any{},
			"measurement_fidelity": map[string]any{
				"version": 1, "probe_transport": "icmp", "acquisition_mode": "raw_icmp",
				"timing_source": "application_monotonic", "hop_visibility": "full",
				"kernel_timestamping": false, "hardware_timestamping": false,
			},
		})
	})
	mux.HandleFunc("GET /v1/agents", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"id": "33333333-3333-3333-3333-333333333333", "name": "agent-1", "hostname": "host-a", "status": "online", "capabilities": []string{"icmp", "tcp"}},
		}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func run(t *testing.T, srv *httptest.Server, args ...string) (stdout, stderr string, code int) {
	return runWithEnv(t, srv, nil, args...)
}

func runWithEnv(t *testing.T, srv *httptest.Server, extra map[string]string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errb bytes.Buffer
	env := func(k string) string {
		if k == "PROBECTL_API_URL" {
			return srv.URL
		}
		if extra != nil {
			return extra[k]
		}
		return ""
	}
	code = runCLI(args, env, &out, &errb)
	return out.String(), errb.String(), code
}

func TestCLIErasureFailurePrintsUnverifiedReportAndExitsNonzero(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		args []string
	}{
		{"tenant", "/v1/lifecycle/erase", []string{"lifecycle", "erase", "--body", `{"confirm":"acme"}`}},
		{"provider", "/provider/v1/tenants/tn_1/erase", []string{"provider", "erase-tenant", "tn_1", "--body", `{"confirm":"acme"}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tc.path || r.Method != http.MethodPost {
					t.Errorf("unexpected erasure request: %s %s", r.Method, r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":{"code":"erasure_report_unverified","message":"Erasure did not finish cleanly."},"report":{"tenant_id":"tn_1","report_sha256":"partial-digest","stores":[]},"report_verified":false}`))
			}))
			t.Cleanup(srv.Close)
			stdout, stderr, code := run(t, srv, tc.args...)
			if code == 0 || !strings.Contains(stderr, "erasure_report_unverified") {
				t.Fatalf("erasure failure exit=%d stderr=%q", code, stderr)
			}
			var env struct {
				Report struct {
					SHA string `json:"report_sha256"`
				} `json:"report"`
				Verified bool `json:"report_verified"`
			}
			if err := json.Unmarshal([]byte(stdout), &env); err != nil || env.Report.SHA != "partial-digest" || env.Verified {
				t.Fatalf("CLI lost or mislabeled unverified report: stdout=%q err=%v", stdout, err)
			}
		})
	}
}

func TestCLIHelpLocalizes(t *testing.T) { //nolint:misspell // Spanish locale copy.
	srv := fakeAPI(t)
	out, _, code := runWithEnv(t, srv, map[string]string{"PROBECTL_LOCALE": "es-MX"}, "help")
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(out, "Uso:") || !strings.Contains(out, "Comandos:") { //nolint:misspell // Spanish locale copy.
		t.Fatalf("Spanish help missing localized headings:\n%s", out)
	}
	if strings.Contains(out, "Usage:") {
		t.Fatalf("Spanish help leaked English heading:\n%s", out)
	}
}

func TestCLIRootHelpFlagsSucceedOnStdout(t *testing.T) {
	for _, args := range [][]string{{"-h"}, {"--help"}, {"--json", "--help"}} {
		var out, errs bytes.Buffer
		code := runCLI(args, func(string) string { return "" }, &out, &errs)
		if code != 0 {
			t.Fatalf("%v exit = %d, want 0", args, code)
		}
		if !strings.Contains(out.String(), "Usage:") {
			t.Fatalf("%v stdout lacks usage: %q", args, out.String())
		}
		if errs.Len() != 0 {
			t.Fatalf("%v stderr = %q, want empty", args, errs.String())
		}
	}
}

func TestCLIUnknownCommandLocalizes(t *testing.T) { //nolint:misspell // Spanish locale copy.
	srv := fakeAPI(t)
	_, errs, code := runWithEnv(t, srv, map[string]string{"PROBECTL_LOCALE": "es"}, "wat")
	if code != 2 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(errs, `comando desconocido "wat"`) { //nolint:misspell // Spanish locale copy.
		t.Fatalf("stderr missing localized unknown command:\n%s", errs)
	}
}

// The default base URL is asserted from the resolved flag set, not by dialing
// it: a control plane listening on the developer's :8443 (the lab, a local
// stack) used to turn this into an authentication error (DPR-031).
func TestCLIDefaultAPIURLIsHTTPS(t *testing.T) {
	var out, errb bytes.Buffer
	code := runCLI([]string{"-h"}, func(string) string { return "" }, &out, &errb)
	usage := out.String() + errb.String()
	if code == 1 && !strings.Contains(usage, "-url") {
		t.Fatalf("usage exit = %d, stdout=%s stderr=%s", code, out.String(), errb.String())
	}
	if !strings.Contains(usage, "default https://localhost:8443") {
		t.Fatalf("default API URL was not HTTPS :8443, usage=%s", usage)
	}
	if strings.Contains(usage, "http://localhost:8080") {
		t.Fatalf("default API URL regressed to plaintext :8080, usage=%s", usage)
	}
}

func TestCLIAPIErrorLocalizesByStableCode(t *testing.T) {
	srv := fakeAPI(t)
	_, errs, code := runWithEnv(t, srv, map[string]string{"PROBECTL_LOCALE": "es"}, "test", "get", "missing")
	if code != 1 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(errs, "No encontrado (not_found)") {
		t.Fatalf("stderr missing localized API error:\n%s", errs)
	}
	if strings.Contains(errs, "test not found") {
		t.Fatalf("stderr leaked server English fallback:\n%s", errs)
	}
}

func TestCLIAPIErrorIncludesRequestID(t *testing.T) {
	ok, err := formatAPIError([]byte(`{"error":{"code":"unavailable","message":"try later","request_id":"req-123"}}`), "en")
	if !ok {
		t.Fatal("formatAPIError did not recognize API error envelope")
	}
	if got := err.Error(); !strings.Contains(got, "request_id=req-123") || !strings.Contains(got, "unavailable") {
		t.Fatalf("formatted error missing code/request_id: %s", got)
	}
}

func TestCLITestList(t *testing.T) {
	srv := fakeAPI(t)
	out, _, code := run(t, srv, "test", "list")
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(out, "edge-dns") || !strings.Contains(out, "NAME") || !strings.Contains(out, "11111111-1111-1111-1111-111111111111") {
		t.Errorf("table output missing expected rows:\n%s", out)
	}
}

func TestCLITestListJSON(t *testing.T) {
	srv := fakeAPI(t)
	out, _, code := run(t, srv, "--json", "test", "list")
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	var tests []Test
	if err := json.Unmarshal([]byte(out), &tests); err != nil {
		t.Fatalf("output is not a JSON array: %v\n%s", err, out)
	}
	if len(tests) != 1 || tests[0].Name != "edge-dns" {
		t.Errorf("decoded = %+v", tests)
	}
}

func TestCLITestPathPreservesMeasurementFidelityReceipt(t *testing.T) {
	srv := fakeAPI(t)
	out, errs, code := run(t, srv, "--json", "test", "path", "11111111-1111-1111-1111-111111111111")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	var got struct {
		MeasurementFidelity struct {
			AcquisitionMode      string `json:"acquisition_mode"`
			TimingSource         string `json:"timing_source"`
			HardwareTimestamping bool   `json:"hardware_timestamping"`
		} `json:"measurement_fidelity"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("path output is not JSON: %v\n%s", err, out)
	}
	if got.MeasurementFidelity.AcquisitionMode != "raw_icmp" ||
		got.MeasurementFidelity.TimingSource != "application_monotonic" ||
		got.MeasurementFidelity.HardwareTimestamping {
		t.Fatalf("measurement fidelity was not preserved: %+v", got.MeasurementFidelity)
	}
}

func TestCLITestCreate(t *testing.T) {
	srv := fakeAPI(t)
	out, errs, code := run(t, srv, "test", "create", "--name", "x", "--type", "icmp", "--target", "1.1.1.1", "--param", "count=5")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "created test") {
		t.Errorf("unexpected output: %s", out)
	}
}

func TestCLITestCreateBrowserScriptParam(t *testing.T) {
	const script = `{"name":"login","start_url":"https://app.example/login","steps":[{"action":"goto"},{"action":"assert_status","status":200}]}`
	var seen testRequest
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/tests", func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&seen); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		out := Test{
			ID:              "22222222-2222-2222-2222-222222222222",
			Name:            seen.Name,
			Type:            seen.Type,
			Target:          seen.Target,
			IntervalSeconds: seen.IntervalSeconds,
			TimeoutSeconds:  seen.TimeoutSeconds,
			Params:          seen.Params,
			Enabled:         seen.Enabled,
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(out)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv, "--json", "test", "create",
		"--name", "login-browser",
		"--type", "browser",
		"--target", "https://app.example/login",
		"--param", "script="+script)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if seen.Type != "browser" || seen.Target != "https://app.example/login" {
		t.Fatalf("request = %+v", seen)
	}
	if seen.Params["script"] != script {
		t.Fatalf("script param was not preserved: %q", seen.Params["script"])
	}
	var created Test
	if err := json.Unmarshal([]byte(out), &created); err != nil {
		t.Fatalf("json output: %v\n%s", err, out)
	}
	if created.Params["script"] != script {
		t.Fatalf("json output lost script param: %+v", created)
	}
}

func TestCLITestCreateRequiresFlags(t *testing.T) {
	srv := fakeAPI(t)
	_, errs, code := run(t, srv, "test", "create", "--name", "x")
	if code != 2 || !strings.Contains(errs, "required") {
		t.Errorf("missing --type should fail with usage; code=%d stderr=%s", code, errs)
	}
}

func TestCLIAgentList(t *testing.T) {
	srv := fakeAPI(t)
	out, _, code := run(t, srv, "agent", "list")
	if code != 0 || !strings.Contains(out, "agent-1") || !strings.Contains(out, "icmp,tcp") || !strings.Contains(out, "33333333-3333-3333-3333-333333333333") {
		t.Errorf("agent list output: code=%d\n%s", code, out)
	}
}

func TestCLIRolloutSurfaceHelp(t *testing.T) {
	var out, errs bytes.Buffer
	code := runCLI([]string{"rollout", "help"}, func(string) string { return "" }, &out, &errs)
	if code != 2 {
		t.Fatalf("rollout help exit = %d, want usage exit 2", code)
	}
	usage := errs.String()
	for _, want := range []string{
		"rollout",
		"fleet rollouts",
		"create",
		"advance <id>",
		"verify <id>",
		"halt <id>",
		"resume <id>",
		"Flags: --query k=v (repeatable), --body JSON, global --json",
	} {
		if !strings.Contains(usage, want) {
			t.Fatalf("rollout help missing %q:\n%s", want, usage)
		}
	}
}

func TestCLIRolloutSurfaceMapsHumanGatedOps(t *testing.T) {
	spec, ok := surfaceCommands["rollout"]
	if !ok {
		t.Fatal("rollout CLI surface is not registered")
	}
	cases := map[string]apiOp{
		"create":  {Method: http.MethodPost, Path: "/v1/rollouts"},
		"advance": {Method: http.MethodPost, Path: "/v1/rollouts/{id}/advance", ArgName: "id"},
		"verify":  {Method: http.MethodPost, Path: "/v1/rollouts/{id}/verify", ArgName: "id"},
		"halt":    {Method: http.MethodPost, Path: "/v1/rollouts/{id}/halt", ArgName: "id"},
		"resume":  {Method: http.MethodPost, Path: "/v1/rollouts/{id}/resume", ArgName: "id"},
	}
	for name, want := range cases {
		got, ok := spec.Ops[name]
		if !ok {
			t.Fatalf("rollout CLI missing %q", name)
		}
		if got.Method != want.Method || got.Path != want.Path || got.ArgName != want.ArgName {
			t.Fatalf("rollout %s = %+v, want %+v", name, got, want)
		}
	}
}

func TestCLIDiagnosticsStatusDescribesNativeSelfObservability(t *testing.T) {
	spec, ok := surfaceCommands["diagnostics"]
	if !ok {
		t.Fatal("diagnostics CLI surface is not registered")
	}
	status, ok := spec.Ops["status"]
	if !ok {
		t.Fatal("diagnostics status operation is not registered")
	}
	if status.Method != http.MethodGet ||
		status.Path != "/v1/diagnostics" ||
		status.Description != "show native local self-observability and actionable readiness findings" {
		t.Fatalf("diagnostics status = %+v", status)
	}
}

func TestCLIDashboardAndReportSurfacesMapEveryOperation(t *testing.T) {
	cases := map[string]map[string]apiOp{
		"dashboard": {
			"list":   {Method: http.MethodGet, Path: "/v1/dashboards"},
			"create": {Method: http.MethodPost, Path: "/v1/dashboards"},
			"get":    {Method: http.MethodGet, Path: "/v1/dashboards/{id}", ArgName: "id"},
			"export": {Method: http.MethodGet, Path: "/v1/dashboards/{id}/manifest", ArgName: "id"},
			"import": {Method: http.MethodPost, Path: "/v1/dashboard-manifests/import"},
		},
		"dashboard-report": {
			"schedules":       {Method: http.MethodGet, Path: "/v1/dashboard-report-schedules"},
			"create-schedule": {Method: http.MethodPost, Path: "/v1/dashboard-report-schedules"},
			"update-schedule": {Method: http.MethodPatch, Path: "/v1/dashboard-report-schedules/{id}", ArgName: "id"},
			"generate":        {Method: http.MethodPost, Path: "/v1/dashboard-reports"},
			"artifacts":       {Method: http.MethodGet, Path: "/v1/dashboard-report-artifacts"},
			"download":        {Method: http.MethodGet, Path: "/v1/dashboard-report-artifacts/{id}", ArgName: "id"},
		},
	}
	for group, operations := range cases {
		spec, ok := surfaceCommands[group]
		if !ok {
			t.Fatalf("%s CLI surface is not registered", group)
		}
		for name, want := range operations {
			got, ok := spec.Ops[name]
			if !ok {
				t.Fatalf("%s CLI missing %q", group, name)
			}
			if got.Method != want.Method || got.Path != want.Path || got.ArgName != want.ArgName {
				t.Fatalf("%s %s = %+v, want %+v", group, name, got, want)
			}
		}
	}
}

func TestCLIDashboardManifestUsesStdoutStdinAndExplicitConfirmation(t *testing.T) {
	manifest := `{"api_version":"probectl.io/dashboard/v1","kind":"Dashboard","metadata":{"name":"Fleet"},"spec":{"preset":"operator","shared":false,"definition":{"absolute_from":"2026-07-26T10:00:00Z","absolute_to":"2026-07-26T11:00:00Z","provenance":["native"],"redaction_state":"redacted","coverage_limitations":["bounded"],"metrics":[]}}}`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/dashboards/{id}/manifest", func(w http.ResponseWriter, r *http.Request) {
		if got := r.PathValue("id"); got != "view/one" {
			t.Fatalf("dashboard id = %q", got)
		}
		if got := r.Header.Get("X-Probectl-Tenant"); got != "tenant-a" {
			t.Fatalf("tenant header = %q", got)
		}
		_, _ = w.Write([]byte(manifest))
	})
	var confirms []bool
	mux.HandleFunc("POST /v1/dashboard-manifests/import", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Manifest json.RawMessage `json:"manifest"`
			Confirm  bool            `json:"confirm"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if string(body.Manifest) != manifest {
			t.Fatalf("manifest changed in transit:\n%s", body.Manifest)
		}
		confirms = append(confirms, body.Confirm)
		status := "preview"
		if body.Confirm {
			status = "created"
			w.WriteHeader(http.StatusCreated)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": status})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	env := func(key string) string {
		if key == "PROBECTL_API_URL" {
			return srv.URL
		}
		return ""
	}

	var stdout, stderr bytes.Buffer
	code := RunWithStdin(
		[]string{"--tenant", "tenant-a", "dashboard", "export", "view/one"},
		env, strings.NewReader(""), &stdout, &stderr,
	)
	if code != 0 || stdout.String() != manifest {
		t.Fatalf("export code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = RunWithStdin(
		[]string{"dashboard", "import", "--file", "-"},
		env, strings.NewReader(manifest), &stdout, &stderr,
	)
	if code != 0 || !strings.Contains(stdout.String(), `"status": "preview"`) {
		t.Fatalf("preview code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = RunWithStdin(
		[]string{"dashboard", "import", "--confirm"},
		env, strings.NewReader(manifest), &stdout, &stderr,
	)
	if code != 0 || !strings.Contains(stdout.String(), `"status": "created"`) {
		t.Fatalf("confirm code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if len(confirms) != 2 || confirms[0] || !confirms[1] {
		t.Fatalf("confirmation sequence = %v", confirms)
	}
}

func TestCLIDashboardManifestRejectsMalformedAndOversizeInputBeforeRequest(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
	}{
		{name: "malformed", input: `{"api_version":`},
		{name: "oversize", input: "{" + strings.Repeat("x", maxDashboardManifestInput)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := RunWithStdin(
				[]string{"dashboard", "import"},
				func(string) string { return "http://127.0.0.1:1" },
				strings.NewReader(tc.input), &stdout, &stderr,
			)
			if code != 2 || !strings.Contains(stderr.String(), "dashboard import:") {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestCLIDashboardReportDownloadStreamsAuditedArtifact(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/dashboard-report-artifacts/{id}", func(w http.ResponseWriter, r *http.Request) {
		if got := r.PathValue("id"); got != "artifact/one" {
			t.Fatalf("artifact id = %q", got)
		}
		if got := r.Header.Get("X-Probectl-Tenant"); got != "tenant-a" {
			t.Fatalf("tenant header = %q", got)
		}
		w.Header().Set("Content-Type", "text/csv")
		_, _ = w.Write([]byte("metric,value\nlatency,12\n"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv, "--tenant", "tenant-a", "dashboard-report", "download", "artifact/one")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if out != "metric,value\nlatency,12\n" {
		t.Fatalf("download = %q", out)
	}
}

func TestCLIInventoryViewSurfaceMapsSavedViews(t *testing.T) {
	spec, ok := surfaceCommands["inventory-view"]
	if !ok {
		t.Fatal("inventory-view CLI surface is not registered")
	}
	cases := map[string]apiOp{
		"list":   {Method: http.MethodGet, Path: "/v1/inventory/views"},
		"create": {Method: http.MethodPost, Path: "/v1/inventory/views"},
		"get":    {Method: http.MethodGet, Path: "/v1/inventory/views/{id}", ArgName: "id"},
	}
	for name, want := range cases {
		got, ok := spec.Ops[name]
		if !ok {
			t.Fatalf("inventory-view CLI missing %q", name)
		}
		if got.Method != want.Method || got.Path != want.Path || got.ArgName != want.ArgName {
			t.Fatalf("inventory-view %s = %+v, want %+v", name, got, want)
		}
	}
}

func TestCLIHierarchySurfaceMapsOrgTeamProjectOps(t *testing.T) {
	spec, ok := surfaceCommands["hierarchy"]
	if !ok {
		t.Fatal("hierarchy CLI surface is not registered")
	}
	cases := map[string]apiOp{
		"show":           {Method: http.MethodGet, Path: "/v1/hierarchy"},
		"create-org":     {Method: http.MethodPost, Path: "/v1/hierarchy/orgs"},
		"create-team":    {Method: http.MethodPost, Path: "/v1/hierarchy/orgs/{id}/teams", ArgName: "id"},
		"create-project": {Method: http.MethodPost, Path: "/v1/hierarchy/teams/{id}/projects", ArgName: "id"},
	}
	for name, want := range cases {
		got, ok := spec.Ops[name]
		if !ok {
			t.Fatalf("hierarchy CLI missing %q", name)
		}
		if got.Method != want.Method || got.Path != want.Path || got.ArgName != want.ArgName {
			t.Fatalf("hierarchy %s = %+v, want %+v", name, got, want)
		}
	}
}

func TestCLICollectorRegister(t *testing.T) {
	var seen map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/collectors/register", func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&seen); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tenant_id":    "00000000-0000-0000-0000-000000000001",
			"agent_id":     "11111111-1111-4111-8111-111111111111",
			"plane":        "flow",
			"capabilities": []string{"collector", "flow"},
			"config": map[string]any{
				"env":  map[string]string{"PROBECTL_FLOW_TENANT": "00000000-0000-0000-0000-000000000001", "PROBECTL_FLOW_AGENT_ID": "11111111-1111-4111-8111-111111111111"},
				"yaml": map[string]string{"tenant_id": "00000000-0000-0000-0000-000000000001", "agent_id": "11111111-1111-4111-8111-111111111111"},
			},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	body := `{"token":"pjt_token","plane":"flow","hostname":"edge-flow"}`
	out, errs, code := run(t, srv, "--json", "collector", "register", "--body", body)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if seen["token"] != "pjt_token" || seen["plane"] != "flow" || seen["hostname"] != "edge-flow" {
		t.Fatalf("request body = %#v", seen)
	}
	if !strings.Contains(out, `"plane": "flow"`) || !strings.Contains(out, "PROBECTL_FLOW_AGENT_ID") {
		t.Fatalf("collector registration output missing identity/config: %s", out)
	}
}

func TestCLIJourneyCriticalSurfaceCommands(t *testing.T) {
	var seenAsk map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/incidents", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("status"); got != "open" {
			t.Fatalf("incident status query = %q, want open", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"id": "incident-123456789", "title": "WAN loss", "severity": "critical", "description": "edge packet loss"},
		}})
	})
	mux.HandleFunc("GET /v1/alerts/active", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"rule_id": "r1", "rule_name": "packet loss", "severity": "warning", "metric": "probectl_probe_loss_ratio", "value": 0.2, "since": "2026-12-16T10:00:00Z"},
		}})
	})
	mux.HandleFunc("GET /v1/alerts/r1/evaluations", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("fingerprint"); got != "eval:db-series" {
			t.Fatalf("evaluation fingerprint query = %q", got)
		}
		if got := r.URL.Query().Get("limit"); got != "5" {
			t.Fatalf("evaluation limit query = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"freshness": "current",
			"items": []map[string]any{{
				"state":          "firing",
				"observed_value": 250,
				"reason":         "probectl_result_rtt_ms=250 gt 100",
			}},
		})
	})
	mux.HandleFunc("GET /v1/alerts/maintenance", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"id": "mw-db", "name": "database patch", "recurrence": "daily", "reason": "planned maintenance"},
		}})
	})
	mux.HandleFunc("POST /v1/alerts/maintenance", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode maintenance request: %v", err)
		}
		if body["name"] != "database patch" {
			t.Fatalf("maintenance request body = %#v", body)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "mw-new", "name": body["name"], "status": "created"})
	})
	mux.HandleFunc("POST /v1/alerts/maintenance/preview", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode maintenance preview request: %v", err)
		}
		if body["rule_id"] != "r1" {
			t.Fatalf("maintenance preview body = %#v", body)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"window_id": "mw-db", "name": "database patch", "status": "matched"},
		}})
	})
	mux.HandleFunc("POST /v1/alerts/test-channel", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode alert channel test request: %v", err)
		}
		if body["channel_id"] != "pagerduty-primary" {
			t.Fatalf("alert channel test body = %#v", body)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "alert-channel-test",
			"name":    "pagerduty-primary",
			"status":  "sent",
			"summary": "test alert delivered",
		})
	})
	mux.HandleFunc("DELETE /v1/alerts/maintenance/mw-db", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/oncall/test", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode oncall test request: %v", err)
		}
		if body["connector_id"] != "slack-1" {
			t.Fatalf("oncall test body = %#v", body)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "oncall-test",
			"name":    "slack-1",
			"status":  "sent",
			"summary": "test notification delivered",
		})
	})
	mux.HandleFunc("GET /v1/topology", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"nodes": []map[string]any{{"id": "edge-1", "name": "edge router"}},
			"links": []map[string]any{{"source": "edge-1", "target": "isp-1"}},
		})
	})
	mux.HandleFunc("POST /v1/ai/ask", func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&seenAsk); err != nil {
			t.Fatalf("decode ask request: %v", err)
		}
		if _, ok := seenAsk["tenant_id"]; ok {
			t.Fatalf("ask request body must not carry tenant_id: %#v", seenAsk)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"answer_id":  "answer-1",
			"root_cause": "ISP loss beyond edge",
			"confidence": "high",
		})
	})
	mux.HandleFunc("GET /v1/remediation/proposals", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"id": "rem-1", "name": "open_ticket", "status": "pending", "description": "requires human approval"},
		}})
	})
	mux.HandleFunc("GET /v1/slos", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"name": "api availability", "service": "checkout", "objective": 0.999, "attainment": 0.9995, "error_budget_remaining": 0.5, "total_events": 1200},
		}})
	})
	mux.HandleFunc("GET /v1/cost/summary", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"summary":  "monthly network cost normal",
			"currency": "USD",
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	body := `{"question":"Why is WAN loss high?","subject":{"incident_id":"incident-123456789","target":"edge-1"}}`
	maintenanceBody := `{"name":"database patch","starts_at":"2026-06-04T12:00:00Z","ends_at":"2026-06-04T13:00:00Z"}`
	maintenancePreviewBody := `{"rule_id":"r1","labels":{"target":"db"},"from":"2026-06-04T12:00:00Z","to":"2026-06-05T12:00:00Z"}`
	alertChannelTestBody := `{"channel_id":"pagerduty-primary"}`
	oncallTestBody := `{"connector_id":"slack-1"}`
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{name: "incidents", args: []string{"incident", "list", "--query", "status=open"}, want: []string{"WAN loss", "critical"}},
		{name: "alerts", args: []string{"alert", "active"}, want: []string{"packet loss", "warning"}},
		{name: "alert-evaluations", args: []string{"--json", "alert", "evaluations", "r1", "--query", "fingerprint=eval:db-series", "--query", "limit=5"}, want: []string{"firing", "probectl_result_rtt_ms=250 gt 100"}},
		{name: "maintenance", args: []string{"alert", "maintenance"}, want: []string{"database patch", "daily"}},
		{name: "maintenance-upsert", args: []string{"alert", "maintenance-upsert", "--body", maintenanceBody}, want: []string{"mw-new", "database patch"}},
		{name: "maintenance-preview", args: []string{"alert", "maintenance-preview", "--body", maintenancePreviewBody}, want: []string{"mw-db", "matched"}},
		{name: "maintenance-delete", args: []string{"alert", "maintenance-delete", "mw-db"}, want: []string{"ok"}},
		{name: "alert-test-channel", args: []string{"alert", "test-channel", "--body", alertChannelTestBody}, want: []string{"pagerduty-primary", "sent"}},
		{name: "oncall-test", args: []string{"oncall", "test", "--body", oncallTestBody}, want: []string{"slack-1", "sent"}},
		{name: "topology", args: []string{"topology", "show"}, want: []string{"edge router", "isp-1"}},
		{name: "ask", args: []string{"ai", "ask", "--body", body}, want: []string{"ISP loss beyond edge", "high"}},
		{name: "remediation", args: []string{"remediation", "list"}, want: []string{"open_ticket", "pending"}},
		{name: "slo", args: []string{"slo", "list"}, want: []string{"api availability", "checkout", "0.9995"}},
		{name: "cost", args: []string{"cost", "summary"}, want: []string{"monthly network cost normal", "USD"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, errs, code := run(t, srv, tc.args...)
			if code != 0 {
				t.Fatalf("exit = %d, stderr=%s", code, errs)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Fatalf("output missing %q:\n%s", want, out)
				}
			}
		})
	}
	if seenAsk["question"] != "Why is WAN loss high?" {
		t.Fatalf("ask request body = %#v", seenAsk)
	}
}

func TestCLIAlertGroupPrintsInactiveWarning(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/alerts", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items":           []any{},
			"alerting_active": false,
			"warning":         "ALERTING INACTIVE: no query backend; see docs/alerting.md#evaluation-loop",
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv, "alert", "list")
	if code != 0 || !strings.Contains(out, "No items.") {
		t.Fatalf("alert list failed: code=%d stdout=%q stderr=%q", code, out, errs)
	}
	if !strings.Contains(errs, "WARNING: ALERTING INACTIVE") || !strings.Contains(errs, "docs/alerting.md") {
		t.Fatalf("inactive evaluator warning missing from stderr: %q", errs)
	}
}

func TestCLIBGPSurfaceEvents(t *testing.T) {
	op, ok := surfaceCommands["bgp"].Ops["events"]
	if !ok {
		t.Fatal("missing probectl bgp events surface")
	}
	if op.Method != http.MethodGet || op.Path != "/v1/bgp/events" {
		t.Fatalf("bgp events op = %+v, want GET /v1/bgp/events", op)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/bgp/events", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("prefix"); got != "192.0.2.0/24" {
			t.Fatalf("prefix query = %q, want 192.0.2.0/24", got)
		}
		if got := r.URL.Query().Get("asn"); got != "AS64500" {
			t.Fatalf("asn query = %q, want AS64500", got)
		}
		if got := r.URL.Query().Get("limit"); got != "5" {
			t.Fatalf("limit query = %q, want 5", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{
				"id":          "incident-bgp-1",
				"incident_id": "incident-bgp-1",
				"kind":        "bgp.possible_hijack",
				"severity":    "critical",
				"title":       "possible hijack 192.0.2.0/24",
				"prefix":      "192.0.2.0/24",
				"occurred_at": "2026-06-30T12:00:00Z",
			},
		}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv, "bgp", "events",
		"--query", "prefix=192.0.2.0/24",
		"--query", "asn=AS64500",
		"--query", "limit=5")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "incident") || !strings.Contains(out, "possible hijack") || !strings.Contains(out, "critical") {
		t.Fatalf("BGP table output missing expected event:\n%s", out)
	}
}

func TestCLIFlowTopPreservesStackedFilters(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/flows/top", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query()["filter"]; len(got) != 2 ||
			got[0] != "src:10.0.0.1" || got[1] != "protocol:ipfix" {
			t.Fatalf("filter query = %v, want both ordered filters", got)
		}
		if got := r.URL.Query().Get("by"); got != "dst_country" {
			t.Fatalf("by query = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"key": "DE", "bytes": 8000, "packets": 8, "flows": 1, "exporter_count": 2},
		}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv,
		"flow", "top",
		"--query", "by=dst_country",
		"--query", "filter=src:10.0.0.1",
		"--query", "filter=protocol:ipfix")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "DE") || !strings.Contains(out, "observed by 2 exporters") {
		t.Fatalf("flow top output missing observation multiplicity:\n%s", out)
	}
}

func TestCLIFlowTopDisclosesMissingExporterIdentity(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/flows/top", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"key": "DE", "bytes": 8000, "packets": 8, "flows": 1, "exporter_count": 0},
		}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv, "flow", "top", "--query", "by=dst_country")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "DE") || !strings.Contains(out, "exporter identity unavailable") {
		t.Fatalf("flow top output fabricated missing provenance:\n%s", out)
	}
	if strings.Contains(out, "observed by 0 exporters") {
		t.Fatalf("flow top output turned absence into an observation:\n%s", out)
	}
}

func TestCLIFlowQualityShowsBoundedSafeReceipt(t *testing.T) {
	op := surfaceCommands["flow"].Ops["quality"]
	if op.Method != http.MethodGet || op.Path != "/v1/flows/ingest-quality" {
		t.Fatalf("flow quality op = %+v, want GET /v1/flows/ingest-quality", op)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/flows/ingest-quality", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("agent_id"); got != "flow-agent-a" {
			t.Fatalf("agent_id query = %q, want flow-agent-a", got)
		}
		if got := r.URL.Query().Get("state"); got != "degraded" {
			t.Fatalf("state query = %q, want degraded", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{
				"agent_id": "flow-agent-a", "exporter_address": "2001:db8::44",
				"protocol": "ipfix", "state": "degraded", "reason": "template_missing",
				"next_action": "verify_exporter_templates",
			},
		}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv, "flow", "quality",
		"--query", "agent_id=flow-agent-a",
		"--query", "state=degraded")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "flow-agent-a") ||
		!strings.Contains(out, "2001:db8::44") ||
		!strings.Contains(out, "ipfix / template_missing / verify_exporter_templates") {
		t.Fatalf("flow quality output missing expected receipt:\n%s", out)
	}
}

func TestCLIBGPSetupSurfaceRegistersBGPSource(t *testing.T) {
	op, ok := surfaceCommands["bgp"].Ops["setup"]
	if !ok {
		t.Fatal("missing probectl bgp setup surface")
	}
	if op.Method != http.MethodPost || op.Path != "/v1/collectors/register" {
		t.Fatalf("bgp setup op = %+v, want POST /v1/collectors/register", op)
	}

	var seen map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/collectors/register", func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&seen); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tenant_id":    "00000000-0000-0000-0000-000000000001",
			"agent_id":     "11111111-1111-4111-8111-111111111111",
			"plane":        "bgp",
			"hostname":     "rrc00",
			"capabilities": []string{"collector", "bgp"},
			"config": map[string]any{
				"env": map[string]string{
					"PROBECTL_BGP_TENANT_ID": "00000000-0000-0000-0000-000000000001",
					"PROBECTL_BMP_COLLECTOR": "11111111-1111-4111-8111-111111111111",
				},
				"yaml": map[string]string{
					"tenant_id":   "00000000-0000-0000-0000-000000000001",
					"collector":   "11111111-1111-4111-8111-111111111111",
					"source_type": "bmp",
				},
				"startup_command": "probectl-bmp-listener",
			},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	body := `{"token":"pjt_token","plane":"bgp","hostname":"rrc00"}`
	out, errs, code := run(t, srv, "--json", "bgp", "setup", "--body", body)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if seen["token"] != "pjt_token" || seen["plane"] != "bgp" || seen["hostname"] != "rrc00" {
		t.Fatalf("request body = %#v", seen)
	}
	if !strings.Contains(out, `"plane": "bgp"`) ||
		!strings.Contains(out, "PROBECTL_BMP_COLLECTOR") ||
		!strings.Contains(out, "probectl-bmp-listener") {
		t.Fatalf("BGP setup output missing identity/config: %s", out)
	}
}

func TestCLICoverageSurfaceIsReadOnly(t *testing.T) {
	op, ok := surfaceCommands["coverage"].Ops["vantages"]
	if !ok {
		t.Fatal("missing probectl coverage vantages surface")
	}
	if op.Method != http.MethodGet || op.Path != "/v1/coverage/vantages" {
		t.Fatalf("coverage vantages op = %+v, want GET /v1/coverage/vantages", op)
	}
	debt, ok := surfaceCommands["coverage"].Ops["debt"]
	if !ok {
		t.Fatal("missing probectl coverage debt surface")
	}
	if debt.Method != http.MethodGet || debt.Path != "/v1/coverage/debt" {
		t.Fatalf("coverage debt op = %+v, want GET /v1/coverage/debt", debt)
	}
}

func TestCLIExplorerComparisonSurfaceIsReadOnly(t *testing.T) {
	op, ok := surfaceCommands["explorer"].Ops["compare"]
	if !ok {
		t.Fatal("missing probectl explorer compare surface")
	}
	if op.Method != http.MethodPost || op.Path != "/v1/explorer/compare" {
		t.Fatalf("explorer compare op = %+v, want POST /v1/explorer/compare", op)
	}
	if !strings.Contains(op.Description, "execution receipts") {
		t.Fatalf("explorer compare must explain its execution receipt output: %+v", op)
	}
	query := surfaceCommands["explorer"].Ops["query"]
	if !strings.Contains(query.Description, "tenant-scoped logical execution receipt") {
		t.Fatalf("explorer query must explain its execution receipt output: %+v", query)
	}
}

func TestCLIIncidentJournalSurfaces(t *testing.T) {
	list, ok := surfaceCommands["incident"].Ops["journal"]
	if !ok {
		t.Fatal("missing probectl incident journal surface")
	}
	if list.Method != http.MethodGet || list.Path != "/v1/incidents/{id}/journal" || list.ArgName != "id" {
		t.Fatalf("incident journal op = %+v, want tenant-scoped GET journal", list)
	}
	appendOp, ok := surfaceCommands["incident"].Ops["journal-append"]
	if !ok {
		t.Fatal("missing probectl incident journal-append surface")
	}
	if appendOp.Method != http.MethodPost || appendOp.Path != "/v1/incidents/{id}/journal" ||
		appendOp.ArgName != "id" {
		t.Fatalf("incident journal-append op = %+v, want POST journal", appendOp)
	}
}

func TestCLIDeviceSurfaceListAndMetrics(t *testing.T) {
	if got := surfaceCommands["device"].Ops["list"]; got.Method != http.MethodGet || got.Path != "/v1/devices" {
		t.Fatalf("device list op = %+v, want GET /v1/devices", got)
	}
	if got := surfaceCommands["device"].Ops["metrics"]; got.Method != http.MethodGet || got.Path != "/v1/device/metrics" {
		t.Fatalf("device metrics op = %+v, want GET /v1/device/metrics", got)
	}
	if got := surfaceCommands["device"].Ops["neighbors"]; got.Method != http.MethodGet || got.Path != "/v1/device/neighbors" {
		t.Fatalf("device neighbors op = %+v, want GET /v1/device/neighbors", got)
	}
	if got := surfaceCommands["device"].Ops["outcomes"]; got.Method != http.MethodGet || got.Path != "/v1/device/collection-outcomes" {
		t.Fatalf("device outcomes op = %+v, want GET /v1/device/collection-outcomes", got)
	}
	if got := surfaceCommands["device"].Ops["conflicts"]; got.Method != http.MethodGet || got.Path != "/v1/device/identity-conflicts" {
		t.Fatalf("device conflicts op = %+v, want GET /v1/device/identity-conflicts", got)
	}
	if got := surfaceCommands["device"].Ops["syslog"]; got.Method != http.MethodGet || got.Path != "/v1/device/syslog" {
		t.Fatalf("device syslog op = %+v, want GET /v1/device/syslog", got)
	}
	if got := surfaceCommands["device"].Ops["ingest-syslog"]; got.Method != http.MethodPost || got.Path != "/v1/device/syslog" {
		t.Fatalf("device ingest-syslog op = %+v, want POST /v1/device/syslog", got)
	}
	if got := surfaceCommands["device"].Ops["configs"]; got.Method != http.MethodGet || got.Path != "/v1/device/configs" {
		t.Fatalf("device configs op = %+v, want GET /v1/device/configs", got)
	}
	if got := surfaceCommands["device"].Ops["archive-config"]; got.Method != http.MethodPost || got.Path != "/v1/device/configs" {
		t.Fatalf("device archive-config op = %+v, want POST /v1/device/configs", got)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/devices", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"id": "device:10.0.0.1", "name": "edge-r1", "address": "10.0.0.1"},
		}})
	})
	mux.HandleFunc("GET /v1/device/metrics", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("device"); got != "10.0.0.1" {
			t.Fatalf("device query = %q, want 10.0.0.1", got)
		}
		if got := r.URL.Query().Get("metric"); got != "probectl.device.cpu.utilization" {
			t.Fatalf("metric query = %q, want probectl.device.cpu.utilization", got)
		}
		if got := r.URL.Query().Get("limit"); got != "3" {
			t.Fatalf("limit query = %q, want 3", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"id": "collector-1|10.0.0.1|||probectl_device_cpu_utilization", "device": "10.0.0.1", "name": "probectl_device_cpu_utilization", "summary": "10.0.0.1", "metric": "probectl_device_cpu_utilization", "value": 42, "last_seen": "2026-06-30T12:00:00Z"},
		}})
	})
	mux.HandleFunc("GET /v1/device/neighbors", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("protocol"); got != "lldp" {
			t.Fatalf("neighbor protocol query = %q, want lldp", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"id": "neighbor:abc", "local_device_name": "spine-1", "local_port_id": "xe-0/0/1", "remote_device_name": "leaf-1", "remote_port_id": "Ethernet1", "protocol": "lldp", "freshness": "current"},
		}})
	})
	mux.HandleFunc("GET /v1/device/collection-outcomes", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("state"); got != "failed" {
			t.Fatalf("outcome state query = %q, want failed", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{
				"agent_id": "agent-1", "configured_target": "router-a.internal",
				"protocol": "lldp", "state": "failed", "reason": "poll_failed",
				"row_count": 0, "next_action": "verify_configured_target_access",
			},
		}})
	})
	mux.HandleFunc("GET /v1/device/identity-conflicts", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("status"); got != "active" {
			t.Fatalf("identity conflict status query = %q, want active", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{
				"id":      "ic_device_name_example",
				"kind":    "device_name",
				"status":  "active",
				"subject": "10.0.0.1",
				"claims": []map[string]any{
					{"value": "edge-primary", "source": "snmp"},
					{"value": "edge-secondary", "source": "lldp"},
				},
			},
		}})
	})
	mux.HandleFunc("GET /v1/device/syslog", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("device"); got != "edge-r1" {
			t.Fatalf("syslog device query = %q, want edge-r1", got)
		}
		if got := r.URL.Query().Get("limit"); got != "2" {
			t.Fatalf("syslog limit query = %q, want 2", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"id": "syslog-1", "device": "edge-r1", "severity": 4, "severity_text": "warning", "app_name": "ifmgr", "message": "interface Gi0/1 down"},
		}})
	})
	mux.HandleFunc("POST /v1/device/syslog", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode syslog body: %v", err)
		}
		if body["device"] != "edge-r1" || body["message"] != "interface Gi0/1 down" {
			t.Fatalf("syslog body = %#v", body)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "syslog-2", "device": "edge-r1", "severity": "warning", "summary": "interface Gi0/1 down"})
	})
	mux.HandleFunc("GET /v1/device/configs", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("device"); got != "edge-r1" {
			t.Fatalf("configs device query = %q, want edge-r1", got)
		}
		if got := r.URL.Query().Get("limit"); got != "1" {
			t.Fatalf("configs limit query = %q, want 1", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"id": "config-1", "device": "edge-r1", "source": "gnmi", "version": 3, "content_hash": "sha256:abc123", "drifted": false},
		}})
	})
	mux.HandleFunc("POST /v1/device/configs", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode config body: %v", err)
		}
		if body["device"] != "edge-r1" || body["content"] != "hostname edge-r1" {
			t.Fatalf("config body = %#v", body)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "config-2", "device": "edge-r1", "summary": "sha256:def456"})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv, "device", "list")
	if code != 0 {
		t.Fatalf("list exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "edge-r1") || !strings.Contains(out, "device:1") {
		t.Fatalf("device list output missing expected row:\n%s", out)
	}

	out, errs, code = run(t, srv, "device", "metrics",
		"--query", "device=10.0.0.1",
		"--query", "metric=probectl.device.cpu.utilization",
		"--query", "limit=3")
	if code != 0 {
		t.Fatalf("metrics exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "10.0.0.1") || !strings.Contains(out, "probectl_device_cpu_utilization") {
		t.Fatalf("device metrics output missing expected row:\n%s", out)
	}

	out, errs, code = run(t, srv, "device", "neighbors", "--query", "protocol=lldp")
	if code != 0 {
		t.Fatalf("neighbors exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "leaf-1") || !strings.Contains(out, "current") {
		t.Fatalf("device neighbors output missing expected row:\n%s", out)
	}

	out, errs, code = run(t, srv, "device", "outcomes", "--query", "state=failed")
	if code != 0 {
		t.Fatalf("outcomes exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "agent-1") ||
		!strings.Contains(out, "router-a.internal") ||
		!strings.Contains(out, "lldp / poll_failed / verify_configured_target_access") {
		t.Fatalf("device outcomes output missing expected receipt:\n%s", out)
	}

	out, errs, code = run(t, srv, "device", "conflicts", "--query", "status=active")
	if code != 0 {
		t.Fatalf("conflicts exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "device_name") || !strings.Contains(out, "edge-primary, edge-secondary") {
		t.Fatalf("device conflicts output missing expected row:\n%s", out)
	}

	out, errs, code = run(t, srv, "device", "syslog",
		"--query", "device=edge-r1",
		"--query", "limit=2")
	if code != 0 {
		t.Fatalf("syslog exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "warning") || !strings.Contains(out, "interface Gi0/1 down") {
		t.Fatalf("device syslog output missing expected row:\n%s", out)
	}

	out, errs, code = run(t, srv, "device", "ingest-syslog",
		"--body", `{"device":"edge-r1","message":"interface Gi0/1 down"}`)
	if code != 0 {
		t.Fatalf("ingest-syslog exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, `"id": "syslog-2"`) || !strings.Contains(out, `"device": "edge-r1"`) {
		t.Fatalf("device ingest-syslog output missing expected row:\n%s", out)
	}

	out, errs, code = run(t, srv, "device", "configs",
		"--query", "device=edge-r1",
		"--query", "limit=1")
	if code != 0 {
		t.Fatalf("configs exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "config-1") || !strings.Contains(out, "edge-r1") {
		t.Fatalf("device configs output missing expected row:\n%s", out)
	}

	out, errs, code = run(t, srv, "device", "archive-config",
		"--body", `{"device":"edge-r1","source":"gnmi","content":"hostname edge-r1"}`)
	if code != 0 {
		t.Fatalf("archive-config exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, `"id": "config-2"`) || !strings.Contains(out, `"device": "edge-r1"`) {
		t.Fatalf("device archive-config output missing expected row:\n%s", out)
	}
}

func TestCLIEBPFServiceMapSurface(t *testing.T) {
	op, ok := surfaceCommands["ebpf"].Ops["service-map"]
	if !ok {
		t.Fatal("missing probectl ebpf service-map surface")
	}
	if op.Method != http.MethodGet || op.Path != "/v1/ebpf/service-map" {
		t.Fatalf("ebpf service-map op = %+v, want GET /v1/ebpf/service-map", op)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/ebpf/service-map", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("source"); got != "checkout" {
			t.Fatalf("source query = %q, want checkout", got)
		}
		if got := r.URL.Query().Get("limit"); got != "5" {
			t.Fatalf("limit query = %q, want 5", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{
				"id":               "checkout|payments|port 8443|grpc",
				"name":             "checkout -> payments",
				"summary":          "grpc port 8443",
				"source":           "checkout",
				"destination":      "payments",
				"destination_port": 8443,
				"l7_protocol":      "grpc",
				"bytes":            9000,
			},
		}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv, "ebpf", "service-map",
		"--query", "source=checkout",
		"--query", "limit=5")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "checkout -> payments") || !strings.Contains(out, "grpc port 8443") {
		t.Fatalf("eBPF service map output missing expected row:\n%s", out)
	}
}

func TestCLISIEMStatusSurface(t *testing.T) {
	op, ok := surfaceCommands["siem"].Ops["status"]
	if !ok {
		t.Fatal("missing probectl siem status surface")
	}
	if op.Method != http.MethodGet || op.Path != "/v1/siem/status" {
		t.Fatalf("siem status op = %+v, want GET /v1/siem/status", op)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/siem/status", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":               "siem",
			"name":             "SIEM export",
			"summary":          "SIEM export is configured for splunk/cef at splunk.example:8088",
			"siem_running":     true,
			"enabled":          true,
			"configured":       true,
			"preset":           "splunk",
			"format":           "cef",
			"tls_required":     true,
			"no_drop_delivery": true,
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv, "siem", "status")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "SIEM export") || !strings.Contains(out, "configured for splunk/cef") {
		t.Fatalf("SIEM status output missing expected posture:\n%s", out)
	}
}

func TestCLIOncallStatusSurface(t *testing.T) {
	op, ok := surfaceCommands["oncall"].Ops["status"]
	if !ok {
		t.Fatal("missing probectl oncall status surface")
	}
	if op.Method != http.MethodGet || op.Path != "/v1/oncall/status" {
		t.Fatalf("oncall status op = %+v, want GET /v1/oncall/status", op)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/oncall/status", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":                       "oncall",
			"name":                     "On-call + ITSM",
			"summary":                  "On-call and ITSM integration is configured with 1 outbound connector(s) and 1 inbound webhook(s)",
			"configured":               true,
			"outbound_connector_count": 1,
			"inbound_webhook_count":    1,
			"tls_required":             true,
			"secrets_redacted":         true,
			"providers": []map[string]any{{
				"provider":                 "pagerduty",
				"outbound_connector_count": 1,
			}},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv, "oncall", "status")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "On-call + ITSM") || !strings.Contains(out, "configured with 1 outbound") {
		t.Fatalf("oncall status output missing expected posture:\n%s", out)
	}
}

func TestCLIIsolationStatusSurface(t *testing.T) {
	op, ok := surfaceCommands["isolation"].Ops["status"]
	if !ok {
		t.Fatal("missing probectl isolation status surface")
	}
	if op.Method != http.MethodGet || op.Path != "/v1/isolation/status" {
		t.Fatalf("isolation status op = %+v, want GET /v1/isolation/status", op)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/isolation/status", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":              "isolation",
			"name":            "Isolation posture",
			"status":          "healthy",
			"summary":         "siloed isolation; RLS healthy; bus lane tenant_namespaced",
			"effective_model": "siloed",
			"lane_namespace": map[string]any{
				"mode":          "tenant_namespaced",
				"namespace":     "t-acme",
				"topic_example": "probectl.t-acme.network.results",
			},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv, "isolation", "status")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if !strings.Contains(out, "Isolation posture") || !strings.Contains(out, "siloed isolation") {
		t.Fatalf("isolation status output missing expected posture:\n%s", out)
	}
}

func TestCLILifecycleExportStreamsTenantBundle(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/lifecycle/export", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("redact"); got != "true" {
			t.Fatalf("redact query = %q, want true", got)
		}
		if got := r.Header.Get("Accept"); got != "application/gzip" {
			t.Fatalf("Accept = %q, want application/gzip", got)
		}
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write([]byte("tenant-bundle-bytes"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv, "lifecycle", "export", "--redact")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if out != "tenant-bundle-bytes" {
		t.Fatalf("tenant bundle stream not copied to stdout: %q", out)
	}
}

func TestCLILifecycleSubjectExportStreamsBundle(t *testing.T) {
	var seen map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/lifecycle/subjects/export", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "alice") {
			t.Fatalf("subject must not travel in URL: %s", r.URL.String())
		}
		if err := json.NewDecoder(r.Body).Decode(&seen); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write([]byte("bundle-bytes"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv, "lifecycle", "subject-export", "--subject", "alice@example.com", "--redact")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if out != "bundle-bytes" {
		t.Fatalf("bundle stream not copied to stdout: %q", out)
	}
	if seen["subject"] != "alice@example.com" || seen["redact"] != true {
		t.Fatalf("request body = %#v", seen)
	}
}

func TestCLILifecycleSubjectEraseRequiresExactConfirm(t *testing.T) {
	srv := fakeAPI(t)
	_, errs, code := run(t, srv, "lifecycle", "subject-erase", "--subject", "alice@example.com", "--confirm", "alice")
	if code != 2 || !strings.Contains(errs, "--confirm") {
		t.Fatalf("bad confirmation should fail locally: code=%d stderr=%s", code, errs)
	}
}

func TestCLILifecycleSubjectErasePostsBody(t *testing.T) {
	var seen map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/lifecycle/subjects/erase", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "alice") {
			t.Fatalf("subject must not travel in URL: %s", r.URL.String())
		}
		if err := json.NewDecoder(r.Body).Decode(&seen); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"complete":      true,
			"subject_hash":  "hash",
			"report_sha256": "sha",
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	out, errs, code := run(t, srv, "--json", "lifecycle", "subject-erase",
		"--subject", "alice@example.com",
		"--confirm", "alice@example.com",
		"--reason", "dsar")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errs)
	}
	if seen["subject"] != "alice@example.com" || seen["confirm"] != "alice@example.com" || seen["reason"] != "dsar" {
		t.Fatalf("request body = %#v", seen)
	}
	if !strings.Contains(out, `"complete": true`) || !strings.Contains(out, `"report_sha256": "sha"`) {
		t.Fatalf("subject erasure report not printed: %s", out)
	}
}

func TestCLIErrorStatusExitsNonZero(t *testing.T) {
	srv := fakeAPI(t)
	_, errs, code := run(t, srv, "test", "get", "44444444-4444-4444-4444-444444444444")
	if code != 1 || !strings.Contains(errs, "test not found (not_found)") {
		t.Errorf("a 404 should exit 1 with the server's message and the API code; code=%d stderr=%s", code, errs)
	}
}

// In English the operator sees what the server says to fix, as the console
// shows it, not the code's generic label: every 422 used to print only
// "Validation failed".
func TestCLIAPIErrorKeepsTheServersMessageInEnglish(t *testing.T) {
	body := []byte(`{"error":{"code":"validation","message":"byok requires byok_ref","request_id":"req-9"}}`)
	for _, locale := range []string{"", "en", "en-GB"} {
		_, err := formatAPIError(body, locale)
		if got := err.Error(); got != "byok requires byok_ref (validation, request_id=req-9)" {
			t.Errorf("locale %q: formatted error = %q, want the server's message", locale, got)
		}
	}
	if _, err := formatAPIError(body, "es"); !strings.HasPrefix(err.Error(), "Validacion fallida (validation") {
		t.Errorf("locale es: formatted error = %q, want the localized message for the code", err)
	}
}

func TestCLIVersionUsesSharedBuildStamp(t *testing.T) {
	original := version.Version
	t.Cleanup(func() { version.Version = original })
	version.Version = "9.8.7-planted-stamp"

	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"version"}, func(string) string { return "" }, &stdout, &stderr); code != 0 ||
		strings.TrimSpace(stdout.String()) != "probectl "+version.Version {
		t.Errorf("version: code=%d out=%q stderr=%q, want shared build stamp %q",
			code, stdout.String(), stderr.String(), version.Version)
	}
}

func TestCLIVersionJSONUsesFullSharedBuildInfo(t *testing.T) {
	originalVersion, originalCommit, originalDate := version.Version, version.Commit, version.Date
	t.Cleanup(func() {
		version.Version, version.Commit, version.Date = originalVersion, originalCommit, originalDate
	})
	version.Version = "9.8.7-json-stamp"
	version.Commit = "0123456789abcdef0123456789abcdef01234567"
	version.Date = "2026-08-11T05:30:00Z"

	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"--json", "version"}, func(string) string { return "" }, &stdout, &stderr); code != 0 {
		t.Fatalf("version --json: code=%d out=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if !json.Valid(stdout.Bytes()) {
		t.Fatalf("version --json emitted invalid JSON: %q", stdout.String())
	}
	var got version.Info
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := version.Get()
	if got != want {
		t.Fatalf("version --json = %+v, want full build info %+v", got, want)
	}
	if got.Commit != version.Commit {
		t.Fatalf("version --json commit = %q, want full linker stamp %q", got.Commit, version.Commit)
	}
}

func TestCLIHelpAndUnknown(t *testing.T) {
	srv := fakeAPI(t)
	if out, _, code := run(t, srv, "help"); code != 0 || !strings.Contains(out, "Usage") {
		t.Errorf("help: code=%d out=%s", code, out)
	}
	if _, errs, code := run(t, srv, "bogus"); code != 2 || !strings.Contains(errs, "unknown command") {
		t.Errorf("unknown: code=%d stderr=%s", code, errs)
	}
	if _, _, code := run(t, srv); code != 2 {
		t.Errorf("no args should exit 2, got %d", code)
	}
}

func TestCLIGenericOutputHelpers(t *testing.T) {
	var out bytes.Buffer
	if code := printGeneric(&out, nil, false, http.MethodDelete); code != 0 || strings.TrimSpace(out.String()) != "ok" {
		t.Fatalf("delete nil output: code=%d out=%q", code, out.String())
	}

	out.Reset()
	if code := printGeneric(&out, map[string]any{"items": []any{}}, false, http.MethodGet); code != 0 || !strings.Contains(out.String(), "No items.") {
		t.Fatalf("empty items output: code=%d out=%q", code, out.String())
	}

	out.Reset()
	items := []any{
		map[string]any{
			"id":          "123456789abcdef",
			"title":       "edge incident",
			"severity":    "critical",
			"description": cliString("wan loss"),
		},
	}
	if code := printGeneric(&out, map[string]any{"items": items}, false, http.MethodGet); code != 0 {
		t.Fatalf("items output code = %d", code)
	}
	got := out.String()
	for _, want := range []string{"ID", "123456789abcdef", "edge incident", "critical", "wan loss"} {
		if !strings.Contains(got, want) {
			t.Fatalf("generic table missing %q:\n%s", want, got)
		}
	}

	if first := firstString(map[string]any{"n": 12}, "n"); first != "" {
		t.Fatalf("non-string firstString = %q, want empty", first)
	}
}

func TestCLISurfaceUsageAndDetailPrinters(t *testing.T) {
	var out bytes.Buffer
	printSurfaceUsage(&out, surfaceCommand{
		Name:    "incidents",
		Summary: "incident operations",
		Ops: map[string]apiOp{
			"show": {Method: http.MethodGet, Path: "/v1/incidents/{id}", ArgName: "id"},
			"list": {Method: http.MethodGet, Path: "/v1/incidents"},
		},
	})
	usage := out.String()
	for _, want := range []string{"incidents", "incident operations", "list", "show <id>", "--query k=v"} {
		if !strings.Contains(usage, want) {
			t.Fatalf("surface usage missing %q:\n%s", want, usage)
		}
	}

	out.Reset()
	printTest(&out, Test{
		ID:              "test-1",
		Name:            "dns",
		Type:            "dns",
		Target:          "one.one.one.one",
		IntervalSeconds: 30,
		TimeoutSeconds:  5,
		Enabled:         true,
		Params:          map[string]string{"resolver": "1.1.1.1"},
	})
	if got := out.String(); !strings.Contains(got, "params:") || !strings.Contains(got, "resolver=1.1.1.1") {
		t.Fatalf("test detail missing params:\n%s", got)
	}

	out.Reset()
	printAgent(&out, Agent{
		ID:           "agent-1",
		Name:         "edge",
		Hostname:     "edge-01",
		AgentVersion: "0.4.0",
		Status:       "online",
		Capabilities: []string{"icmp", "dns"},
	})
	if got := out.String(); !strings.Contains(got, "agent_version: 0.4.0") || !strings.Contains(got, "icmp, dns") {
		t.Fatalf("agent detail output wrong:\n%s", got)
	}
}

// DPR-027: the directory surface lets a tenant administrator manage people and
// roles without SCIM or control-host access; revoke names two positional path
// parameters, which the runner substitutes in order.
func TestCLIDirectorySurfaceCoversPeopleAndRoles(t *testing.T) {
	spec, ok := surfaceCommands["directory"]
	if !ok {
		t.Fatal("directory CLI surface is not registered")
	}
	cases := map[string]apiOp{
		"users":       {Method: http.MethodGet, Path: "/v1/directory/users"},
		"roles":       {Method: http.MethodGet, Path: "/v1/directory/roles"},
		"create-user": {Method: http.MethodPost, Path: "/v1/directory/users"},
		"grant":       {Method: http.MethodPost, Path: "/v1/directory/users/{id}/roles", ArgName: "id"},
		"revoke":      {Method: http.MethodDelete, Path: "/v1/directory/users/{id}/roles/{role}", ArgName: "id,role"},
	}
	for name, want := range cases {
		got, ok := spec.Ops[name]
		if !ok {
			t.Fatalf("directory CLI missing %q", name)
		}
		if got.Method != want.Method || got.Path != want.Path || got.ArgName != want.ArgName {
			t.Fatalf("directory %s = %+v, want %+v", name, got, want)
		}
	}
	var gotPath, gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	cfg := Config{BaseURL: srv.URL, Token: "t"}
	var out, errOut bytes.Buffer
	if code := runRawOperation(cfg, spec.Ops["revoke"], []string{"u-42", "editor"}, &out, &errOut); code != 0 {
		t.Fatalf("revoke exit %d: %s", code, errOut.String())
	}
	if gotMethod != http.MethodDelete || gotPath != "/v1/directory/users/u-42/roles/editor" {
		t.Fatalf("revoke sent %s %s, want DELETE /v1/directory/users/u-42/roles/editor", gotMethod, gotPath)
	}
	errOut.Reset()
	if code := runRawOperation(cfg, spec.Ops["revoke"], []string{"u-42"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "missing <role>") {
		t.Fatalf("revoke without the role must fail with usage, got %d %q", code, errOut.String())
	}
}

// TestCLIAuditStreamsRenderTheirOwnColumns (DPR-040): audit events are not
// id/name/status objects, so both audit surfaces declare their table shape
// and the human output shows what an auditor needs — sequence, time, actor,
// action, target — instead of one bare id per row and three empty columns.
func TestCLIAuditStreamsRenderTheirOwnColumns(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/provider/v1/audit" && r.URL.Path != "/v1/audit" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"seq":27,"created_at":"2026-09-17T05:11:18Z","actor":"acme.admin@probectl.local","action":"provider.breakglass_consent","target":"a0a08496-79ad-4aa3-836e-da6a65848bdd","data":{"tenant":"88929fbe"},"prev_hash":"x","hash":"y"}],"next":27,"order":"desc"}`))
	}))
	defer srv.Close()
	cfg := Config{BaseURL: srv.URL, Token: "t"}
	for _, tc := range []struct {
		surface, op string
	}{{"provider", "audit"}, {"audit", "list"}} {
		var out, errOut bytes.Buffer
		op := surfaceCommands[tc.surface].Ops[tc.op]
		if code := runRawOperation(cfg, op, nil, &out, &errOut); code != 0 {
			t.Fatalf("%s %s exit %d: %s", tc.surface, tc.op, code, errOut.String())
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != 2 {
			t.Fatalf("%s %s: want header + 1 row, got %q", tc.surface, tc.op, out.String())
		}
		header := strings.Fields(lines[0])
		if strings.Join(header, " ") != "SEQ CREATED ACTOR ACTION TARGET" {
			t.Fatalf("%s %s header = %q", tc.surface, tc.op, lines[0])
		}
		row := strings.Fields(lines[1])
		want := []string{"27", "2026-09-17T05:11:18Z", "acme.admin@probectl.local", "provider.breakglass_consent", "a0a08496-79ad-4aa3-836e-da6a65848bdd"}
		if strings.Join(row, " ") != strings.Join(want, " ") {
			t.Fatalf("%s %s row = %q, want %q", tc.surface, tc.op, lines[1], strings.Join(want, " "))
		}
	}
	// The generic table is untouched for surfaces without declared columns.
	if len(surfaceCommands["provider"].Ops["tenants"].Columns) != 0 {
		t.Fatal("tenants must keep the generic id/name/status table")
	}
}

func TestCLIDashboardSchedulePauseResume(t *testing.T) {
	mux := http.NewServeMux()
	var states []bool
	mux.HandleFunc("PATCH /v1/dashboard-report-schedules/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != "schedule/one" || r.Header.Get("X-Probectl-Tenant") != "tenant-a" {
			t.Fatalf("unexpected identity: %s", r.URL.Path)
		}
		var body map[string]bool
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		enabled, ok := body["enabled"]
		if !ok || len(body) != 1 {
			t.Fatalf("unexpected body: %+v", body)
		}
		states = append(states, enabled)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "schedule/one", "enabled": enabled})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for _, body := range []string{`{"enabled":false}`, `{"enabled":true}`} {
		_, errs, code := run(t, srv, "--tenant", "tenant-a", "dashboard-report", "update-schedule", "schedule/one", "--body", body)
		if code != 0 {
			t.Fatalf("exit=%d: %s", code, errs)
		}
	}
	if len(states) != 2 || states[0] || !states[1] {
		t.Fatalf("states=%v", states)
	}
}
