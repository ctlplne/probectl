// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/testspec"
)

// nameTargets replaces the agent ID that a test between agents aims at with the agent's name. Without
// the right to read agents the ID stays.
func nameTargets(c *client, tests []Test) {
	if !slices.ContainsFunc(tests, func(t Test) bool { return t.Type == testspec.AgentType }) {
		return
	}
	raw, err := c.all("/v1/agents")
	if err != nil {
		return
	}
	agents, err := decodeEach[Agent](raw)
	if err != nil {
		return
	}
	for i, t := range tests {
		if at := slices.IndexFunc(agents, func(a Agent) bool { return a.ID == t.Target }); t.Type == testspec.AgentType && at >= 0 {
			tests[i].Target = agents[at].Name
		}
	}
}

// all reads a list to its end, page by page.
func (c *client) all(path string) ([]json.RawMessage, error) {
	items := []json.RawMessage{}
	for after := ""; ; {
		var page struct {
			Items []json.RawMessage `json:"items"`
			Next  string            `json:"next_cursor"`
		}
		query := ""
		if after != "" {
			query = "?after=" + url.QueryEscape(after)
		}
		if err := c.do(http.MethodGet, path+query, nil, &page); err != nil {
			return nil, err
		}
		items = append(items, page.Items...)
		if page.Next == "" || page.Next == after {
			return items, nil
		}
		after = page.Next
	}
}

func decodeEach[T any](raw []json.RawMessage) ([]T, error) {
	out := make([]T, len(raw))
	for i := range raw {
		if err := json.Unmarshal(raw[i], &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// answer asks the server and prints what it says: with --json all of it, also what this version does not know.
func answer[T any](cfg Config, c *client, method, path string, body any, stdout, stderr io.Writer, show func(io.Writer, T)) int {
	var raw json.RawMessage
	if err := c.do(method, path, body, &raw); err != nil {
		return fail(stderr, err)
	}
	if cfg.JSON {
		return printJSON(stdout, raw)
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return fail(stderr, err)
	}
	show(stdout, out)
	return 0
}

// answerList is answer for a whole list.
func answerList[T any](cfg Config, c *client, path string, stdout, stderr io.Writer, show func(io.Writer, []T)) int {
	raw, err := c.all(path)
	if err != nil {
		return fail(stderr, err)
	}
	if cfg.JSON {
		return printJSON(stdout, raw)
	}
	out, err := decodeEach[T](raw)
	if err != nil {
		return fail(stderr, err)
	}
	show(stdout, out)
	return 0
}

func cmdTest(cfg Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "test: expected a subcommand (list|get|create|update|tag|delete|path|path-history|run|run-status|run-events)")
		return 2
	}
	c := newClient(cfg)
	switch args[0] {
	case "list":
		if wantsHelp(args) {
			usage(stdout, cfg.Locale)
			return 0
		}
		return answerList(cfg, c, "/v1/tests", stdout, stderr, func(w io.Writer, tests []Test) {
			nameTargets(c, tests)
			printTests(w, tests)
		})
	case "get":
		if wantsHelp(args) {
			usage(stdout, cfg.Locale)
			return 0
		}
		if len(args) < 2 {
			fmt.Fprintln(stderr, "test get: missing <id>")
			return 2
		}
		return answer(cfg, c, http.MethodGet, "/v1/tests/"+args[1], nil, stdout, stderr, printTest)
	case "create":
		return testCreate(cfg, c, args[1:], stdout, stderr)
	case "delete":
		if wantsHelp(args) {
			usage(stdout, cfg.Locale)
			return 0
		}
		if len(args) < 2 {
			fmt.Fprintln(stderr, "test delete: missing <id>")
			return 2
		}
		if err := c.do(http.MethodDelete, "/v1/tests/"+args[1], nil, nil); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintln(stdout, "deleted test "+args[1])
		return 0
	case "update":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "test update: missing <id>")
			return 2
		}
		return testUpdate(cfg, c, args[1:], stdout, stderr)
	case "bundle":
		return runRawOperation(cfg, apiOp{Method: http.MethodGet, Path: "/v1/tests/bundle"}, args[1:], stdout, stderr)
	case "path":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "test path: missing <id>")
			return 2
		}
		method := http.MethodGet
		for i, a := range args[2:] {
			if a == "--body" && i+3 <= len(args) {
				method = http.MethodPost
				break
			}
		}
		return runRawOperation(cfg, apiOp{Method: method, Path: "/v1/tests/{id}/path", ArgName: "id"}, args[1:], stdout, stderr)
	case "run":
		return runRawOperation(cfg, apiOp{Method: http.MethodPost, Path: "/v1/tests/{id}/runs", ArgName: "id"}, args[1:], stdout, stderr)
	case "run-status":
		return runRawOperation(cfg, apiOp{Method: http.MethodGet, Path: "/v1/test-runs/{id}", ArgName: "id"}, args[1:], stdout, stderr)
	case "run-events":
		return testRunEvents(c, args[1:], stdout, stderr)
	case "path-history":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "test path-history: missing <id>")
			return 2
		}
		return runRawOperation(cfg, apiOp{Method: http.MethodGet, Path: "/v1/tests/{id}/path/history", ArgName: "id"}, args[1:], stdout, stderr)
	case "tag":
		return testTag(cfg, c, args[1:], stdout, stderr)
	case "path-vantages":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "test path-vantages: missing <id>")
			return 2
		}
		return runRawOperation(cfg, apiOp{Method: http.MethodGet, Path: "/v1/tests/{id}/path/vantages", ArgName: "id"}, args[1:], stdout, stderr)
	case "path-overlay":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "test path-overlay: missing <id>")
			return 2
		}
		return runRawOperation(cfg, apiOp{Method: http.MethodGet, Path: "/v1/tests/{id}/path/overlay", ArgName: "id"}, args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "test: unknown subcommand %q\n", args[0])
		return 2
	}
}

func testCreate(cfg Config, c *client, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("test create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "test name (required)")
	typ := fs.String("type", "", "probe type (required)")
	target := fs.String("target", "", "target (host:port or address)")
	interval := fs.Int("interval", 60, "interval seconds")
	timeout := fs.Int("timeout", 0, "timeout seconds (default 3; 10 for http, 60 for browser)")
	disabled := fs.Bool("disabled", false, "create disabled")
	params := kvFlag{}
	fs.Var(&params, "param", "a k=v parameter (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *name == "" || *typ == "" {
		fmt.Fprintln(stderr, "test create: --name and --type are required")
		return 2
	}
	body := testRequest{
		Name: *name, Type: *typ, Target: *target,
		IntervalSeconds: *interval, TimeoutSeconds: *timeout,
		Params: map[string]string(params), Enabled: !*disabled,
	}
	return answer(cfg, c, http.MethodPost, "/v1/tests", body, stdout, stderr, func(w io.Writer, t Test) {
		fmt.Fprintf(w, "created test %s (%s)\n", t.ID, t.Name)
	})
}

// testTag gives a test the tags that are named, as region=north, and takes off those with no value. The others stay.
func testTag(cfg Config, c *client, args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 || wantsHelp(args) {
		fmt.Fprintln(stderr, "test tag <id> region=north kind=   gives it the tag region, and takes the tag kind off")
		return 2
	}
	path := "/v1/tests/" + url.PathEscape(args[0])
	changes := kvFlag{}
	for _, one := range args[1:] {
		if err := changes.Set(one); err != nil {
			fmt.Fprintln(stderr, "test tag: "+err.Error())
			return 2
		}
	}
	var given testTagSources
	if err := c.do(http.MethodPost, "/v1/tags/tests/resolve", map[string]any{"test_ids": []string{args[0]}}, &given); err != nil {
		return fail(stderr, err)
	}
	all := map[string]string{}
	for _, test := range given.Items {
		for _, tag := range test.Items {
			if tag.Source == "manual" { // a rule or an import keeps its own
				all[tag.Key] = tag.Value
			}
		}
	}
	maps.Copy(all, changes)
	maps.DeleteFunc(all, func(_, value string) bool { return value == "" })
	return answer(cfg, c, http.MethodPut, path+"/tags", map[string]any{"tags": all}, stdout, stderr, func(w io.Writer, now testTagsNow) {
		for _, key := range slices.Sorted(maps.Keys(now.Tags)) {
			fmt.Fprintln(w, clean(key)+"="+clean(now.Tags[key]))
		}
	})
}

// testUpdate changes what the flags name, and nothing else of the test.
func testUpdate(cfg Config, c *client, args []string, stdout, stderr io.Writer) int {
	id := args[0]
	if len(args) == 1 || slices.ContainsFunc(args[1:], func(a string) bool { return strings.HasPrefix(a, "--body") }) || wantsHelp(args) {
		return runRawOperation(cfg, apiOp{Method: http.MethodPut, Path: "/v1/tests/{id}", ArgName: "id",
			Description: "change --name, --target, --interval, --timeout, --enabled=false or --param k=v (k= takes it out), or send --body JSON; what you do not name stays as it is"}, args, stdout, stderr)
	}
	fs := flag.NewFlagSet("test update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name, target := fs.String("name", "", "test name"), fs.String("target", "", "target (host:port or address)")
	interval, timeout := fs.Int("interval", 0, "interval seconds"), fs.Int("timeout", 0, "timeout seconds")
	enabled, params := fs.Bool("enabled", true, "whether it runs"), kvFlag{}
	fs.Var(&params, "param", "a k=v parameter (repeatable); k= takes it out")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "test update: %q is not a flag\n", fs.Arg(0))
		return 2
	}
	body := map[string]any{}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "name":
			body["name"] = *name
		case "target":
			body["target"] = *target
		case "interval":
			body["interval_seconds"] = *interval
		case "timeout":
			body["timeout_seconds"] = *timeout
		case "enabled":
			body["enabled"] = *enabled
		}
	})
	if len(params) > 0 {
		var t Test
		if err := c.do(http.MethodGet, "/v1/tests/"+url.PathEscape(id), nil, &t); err != nil {
			return fail(stderr, err)
		}
		all := map[string]string{}
		maps.Copy(all, t.Params)
		maps.Copy(all, params)
		maps.DeleteFunc(all, func(_, value string) bool { return value == "" })
		body["params"] = all
	}
	return answer(cfg, c, http.MethodPut, "/v1/tests/"+url.PathEscape(id), body, stdout, stderr, printTest)
}

func cmdAgent(cfg Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "agent: expected a subcommand (list|get|delete)")
		return 2
	}
	c := newClient(cfg)
	switch args[0] {
	case "list":
		if wantsHelp(args) {
			usage(stdout, cfg.Locale)
			return 0
		}
		return answerList(cfg, c, "/v1/agents", stdout, stderr, printAgents)
	case "get":
		if wantsHelp(args) {
			usage(stdout, cfg.Locale)
			return 0
		}
		if len(args) < 2 {
			fmt.Fprintln(stderr, "agent get: missing <id>")
			return 2
		}
		return answer(cfg, c, http.MethodGet, "/v1/agents/"+args[1], nil, stdout, stderr, printAgent)
	case "delete":
		if wantsHelp(args) {
			usage(stdout, cfg.Locale)
			return 0
		}
		if len(args) < 2 {
			fmt.Fprintln(stderr, "agent delete: missing <id>")
			return 2
		}
		if err := c.do(http.MethodDelete, "/v1/agents/"+args[1], nil, nil); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintln(stdout, "deregistered agent "+args[1])
		return 0
	case "patch":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "agent patch: missing <id>")
			return 2
		}
		return runRawOperation(cfg, apiOp{Method: http.MethodPatch, Path: "/v1/agents/{id}", ArgName: "id"}, args[1:], stdout, stderr)
	case "enroll-token":
		return runRawOperation(cfg, apiOp{Method: http.MethodPost, Path: "/v1/agents/enroll-tokens"}, args[1:], stdout, stderr)
	case "ci":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "agent ci: missing <id>")
			return 2
		}
		return runRawOperation(cfg, apiOp{Method: http.MethodGet, Path: "/v1/agents/{id}/ci", ArgName: "id"}, args[1:], stdout, stderr)
	case "revoke":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "agent revoke: missing <id>")
			return 2
		}
		return runRawOperation(cfg, apiOp{Method: http.MethodPost, Path: "/v1/agents/{id}/revoke", ArgName: "id"}, args[1:], stdout, stderr)
	default:
		if wantsHelp(args[:1]) || args[0] == "help" {
			fmt.Fprintln(stdout, "agent — the agent fleet\n\nSubcommands: list, get <id>, delete <id>, patch <id>, enroll-token, ci, revoke <id>\nRun probectl agent <subcommand> -h for its flags.")
			return 0
		}
		fmt.Fprintf(stderr, "agent: unknown subcommand %q\n", args[0])
		return 2
	}
}

func cmdDevice(cfg Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return cmdSurface(cfg, surfaceCommands["device"], args, stdout, stderr)
	}
	switch args[0] {
	case "profiles":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "device profiles: no arguments expected")
			return 2
		}
		catalog := device.CollectionProfileCatalog()
		if cfg.JSON {
			return printJSON(stdout, catalog)
		}
		for _, profile := range catalog {
			fmt.Fprintf(
				stdout,
				"%s\tSNMP %s\tgNMI %s\t%s\n",
				profile.Name,
				profile.SNMPInterval,
				profile.GNMISampleInterval,
				profile.Description,
			)
			fmt.Fprintf(stdout, "  SNMP walks: %s\n", strings.Join(profile.SNMPWalks, ", "))
			fmt.Fprintf(stdout, "  gNMI paths: %s\n", strings.Join(profile.GNMIPaths, ", "))
		}
		return 0
	case "config-preview":
		fs := flag.NewFlagSet("device config-preview", flag.ContinueOnError)
		fs.SetOutput(stderr)
		configPath := fs.String("config", os.Getenv("PROBECTL_DEVICE_CONFIG"), "path to the device collector YAML config")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if len(fs.Args()) != 0 {
			fmt.Fprintf(stderr, "device config-preview: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
			return 2
		}
		deviceConfig, err := device.Load(*configPath)
		if err != nil {
			return fail(stderr, err)
		}
		preview, err := deviceConfig.EffectiveCollectionPreview()
		if err != nil {
			return fail(stderr, err)
		}
		return printJSON(stdout, preview)
	default:
		return cmdSurface(cfg, surfaceCommands["device"], args, stdout, stderr)
	}
}

func cmdLifecycle(cfg Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "lifecycle: expected a subcommand")
		return 2
	}
	c := newClient(cfg)
	switch args[0] {
	case "export":
		return lifecycleExport(c, args[1:], stdout, stderr)
	case "subject-export":
		return lifecycleSubjectExport(c, args[1:], stdout, stderr)
	case "subject-erase":
		return lifecycleSubjectErase(cfg, c, args[1:], stdout, stderr)
	default:
		spec := surfaceCommands["lifecycle"]
		return cmdSurface(cfg, spec, args, stdout, stderr)
	}
}

func cmdDashboardReport(cfg Config, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "download" {
		return cmdSurfaceWithStdin(cfg, surfaceCommands["dashboard-report"], args, stdin, stdout, stderr)
	}
	return dashboardReportDownload(cfg, args[1:], stdout, stderr)
}

func dashboardReportDownload(cfg Config, args []string, stdout, stderr io.Writer) int {
	if wantsHelp(args) {
		usage(stdout, cfg.Locale)
		return 0
	}
	if len(args) < 1 {
		fmt.Fprintln(stderr, "dashboard-report download: missing <id>")
		return 2
	}
	if len(args) > 1 {
		fmt.Fprintf(stderr, "dashboard-report download: unexpected args: %s\n", strings.Join(args[1:], " "))
		return 2
	}
	path := "/v1/dashboard-report-artifacts/" + url.PathEscape(args[0])
	if err := newClient(cfg).stream(http.MethodGet, path, nil, stdout); err != nil {
		return fail(stderr, err)
	}
	return 0
}

const maxDashboardManifestInput = 64 << 10

func cmdDashboard(cfg Config, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return cmdSurface(cfg, surfaceCommands["dashboard"], args, stdout, stderr)
	}
	switch args[0] {
	case "export":
		return dashboardExport(cfg, args[1:], stdout, stderr)
	case "import":
		return dashboardImport(cfg, args[1:], stdin, stdout, stderr)
	default:
		return cmdSurface(cfg, surfaceCommands["dashboard"], args, stdout, stderr)
	}
}

func dashboardExport(cfg Config, args []string, stdout, stderr io.Writer) int {
	if wantsHelp(args) {
		usage(stdout, cfg.Locale)
		return 0
	}
	if len(args) < 1 {
		fmt.Fprintln(stderr, "dashboard export: missing <id>")
		return 2
	}
	if len(args) > 1 {
		fmt.Fprintf(stderr, "dashboard export: unexpected args: %s\n", strings.Join(args[1:], " "))
		return 2
	}
	path := "/v1/dashboards/" + url.PathEscape(args[0]) + "/manifest"
	if err := newClient(cfg).stream(http.MethodGet, path, nil, stdout); err != nil {
		return fail(stderr, err)
	}
	return 0
}

func dashboardImport(cfg Config, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dashboard import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filename := fs.String("file", "-", "manifest path, or - for stdin")
	confirm := fs.Bool("confirm", false, "create the dashboard after server validation; otherwise preview only")
	bindingsFile := fs.String("source-bindings-file", "", "destination source slot bindings JSON file (never stdin)")
	financialFile := fs.String("agreement-bindings-file", "", "destination recorded agreement slot bindings JSON file (never stdin)")
	complianceFile := fs.String("compliance-bindings-file", "", "destination measurement points and policy bindings JSON file (never stdin)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(fs.Args()) > 0 {
		fmt.Fprintf(stderr, "dashboard import: unexpected args: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	manifest, err := readDashboardManifest(*filename, stdin)
	if err != nil {
		fmt.Fprintln(stderr, "dashboard import: "+err.Error())
		return 2
	}
	payload := map[string]any{"manifest": json.RawMessage(manifest), "confirm": *confirm}
	for _, bindingFile := range []struct{ path, key string }{{*bindingsFile, "source_bindings"}, {*financialFile, "agreement_bindings"}, {*complianceFile, "compliance_bindings"}} {
		if bindingFile.path == "" {
			continue
		}
		if bindingFile.path == "-" {
			fmt.Fprintln(stderr, "dashboard import: source bindings must use a file; stdin is reserved for the manifest")
			return 2
		}
		data, err := readDashboardManifest(bindingFile.path, nil)
		if err != nil {
			fmt.Fprintln(stderr, "dashboard import source bindings: "+err.Error())
			return 2
		}
		var bindings map[string]json.RawMessage
		if err := json.Unmarshal(data, &bindings); err != nil {
			fmt.Fprintln(stderr, "dashboard import: source bindings must be a JSON object")
			return 2
		}
		payload[bindingFile.key] = bindings
	}
	var out any
	if err := newClient(cfg).do(http.MethodPost, "/v1/dashboard-manifests/import", payload, &out); err != nil {
		return fail(stderr, err)
	}
	return printJSON(stdout, out)
}

func readDashboardManifest(filename string, stdin io.Reader) ([]byte, error) {
	reader := stdin
	var closeFile func() error
	if filename != "-" {
		file, err := os.Open(filename)
		if err != nil {
			return nil, fmt.Errorf("open %q: %w", filename, err)
		}
		reader = file
		closeFile = file.Close
	}
	if closeFile != nil {
		defer closeFile() //nolint:errcheck // the complete bounded read reports meaningful file errors
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxDashboardManifestInput+1))
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	if len(data) > maxDashboardManifestInput {
		return nil, fmt.Errorf("manifest exceeds %d-byte limit", maxDashboardManifestInput)
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' || !json.Valid(data) {
		return nil, fmt.Errorf("manifest must be one valid JSON object")
	}
	return data, nil
}

func lifecycleExport(c *client, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lifecycle export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	redact := fs.Bool("redact", false, "redact PII in the bundle")
	query := kvFlag{}
	fs.Var(&query, "query", "query parameter k=v (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(fs.Args()) > 0 {
		fmt.Fprintf(stderr, "unexpected args: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	params := map[string]string(query)
	if *redact {
		params["redact"] = "true"
	}
	path := withQuery("/v1/lifecycle/export", params)
	if err := c.stream(http.MethodGet, path, nil, stdout); err != nil {
		return fail(stderr, err)
	}
	return 0
}

func lifecycleSubjectExport(c *client, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lifecycle subject-export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	subject := fs.String("subject", "", "subject identifier (required)")
	redact := fs.Bool("redact", false, "redact PII in the bundle")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(fs.Args()) > 0 {
		fmt.Fprintf(stderr, "unexpected args: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if strings.TrimSpace(*subject) == "" {
		fmt.Fprintln(stderr, "lifecycle subject-export: --subject is required")
		return 2
	}
	body := map[string]any{"subject": strings.TrimSpace(*subject), "redact": *redact}
	if err := c.stream(http.MethodPost, "/v1/lifecycle/subjects/export", body, stdout); err != nil {
		return fail(stderr, err)
	}
	return 0
}

func lifecycleSubjectErase(cfg Config, c *client, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lifecycle subject-erase", flag.ContinueOnError)
	fs.SetOutput(stderr)
	subject := fs.String("subject", "", "subject identifier (required)")
	confirm := fs.String("confirm", "", "must exactly match --subject")
	reason := fs.String("reason", "", "operator reason")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(fs.Args()) > 0 {
		fmt.Fprintf(stderr, "unexpected args: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	subj := strings.TrimSpace(*subject)
	if subj == "" {
		fmt.Fprintln(stderr, "lifecycle subject-erase: --subject is required")
		return 2
	}
	if strings.TrimSpace(*confirm) != subj {
		fmt.Fprintln(stderr, "lifecycle subject-erase: --confirm must equal --subject exactly")
		return 2
	}
	body := map[string]any{"subject": subj, "confirm": *confirm, "reason": strings.TrimSpace(*reason)}
	var report any
	if err := c.do(http.MethodPost, "/v1/lifecycle/subjects/erase", body, &report); err != nil {
		return fail(stderr, err)
	}
	return printGeneric(stdout, report, cfg.JSON, http.MethodPost)
}

// kvFlag collects repeated --param k=v flags into a map.
type kvFlag map[string]string

func (k *kvFlag) String() string { return "" }

func (k *kvFlag) Set(v string) error {
	i := strings.IndexByte(v, '=')
	if i < 0 {
		return fmt.Errorf("expected k=v, got %q", v)
	}
	if *k == nil {
		*k = kvFlag{}
	}
	(*k)[v[:i]] = v[i+1:]
	return nil
}

func fail(w io.Writer, err error) int {
	fmt.Fprintln(w, "error: "+err.Error())
	return 1
}
