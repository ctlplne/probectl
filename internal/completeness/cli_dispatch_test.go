// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package completeness

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExactCLIHandlerSpinesMatchShippingSources(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Validator{root: root}).validateInstantTestEventsSpine(); err != nil {
		t.Fatal(err)
	}
	for _, relative := range []string{"../cli/ai.go", "../cli/commands.go", "../cli/incident.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), relative, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			fn, ok := declaration.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			want, tracked := customCLIHandlerSpines[fn.Name.Name]
			if !tracked {
				want, tracked = specialCLICalleeSpines[fn.Name.Name]
			}
			if !tracked {
				continue
			}
			got, ok := canonicalGoBody(fn.Body)
			if !ok {
				t.Fatalf("canonicalize %s", fn.Name.Name)
			}
			if got != want {
				t.Fatalf("%s canonical spine drifted\n--- got ---\n%s\n--- want ---\n%s", fn.Name.Name, got, want)
			}
		}
	}
}

func TestCLIRunPreludeSpineMatchesShippingSource(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "../cli/cli.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "RunWithStdin" || fn.Body == nil || len(fn.Body.List) < 3 {
			continue
		}
		got, ok := canonicalGoStatements(fn.Body.List[:len(fn.Body.List)-3])
		if !ok {
			t.Fatal("canonicalize RunWithStdin prelude")
		}
		if got != cliRunPreludeSpine {
			t.Fatalf("RunWithStdin canonical prelude drifted\n--- got ---\n%s\n--- want ---\n%s", got, cliRunPreludeSpine)
		}
		return
	}
	t.Fatal("RunWithStdin not found")
}

func TestValidatorTracksActualTopLevelCLIDispatch(t *testing.T) {
	tests := []struct {
		name        string
		old         string
		replacement string
	}{
		{name: "case removed", old: `case "test":`, replacement: `case "deleted-test":`},
		{name: "delegate removed", old: `return cmdTest(cfg, rest[1:], stdout, stderr)`, replacement: `return 2`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := fixtureRepo(t)
			path := filepath.Join(root, "internal", "cli", "cli.go")
			mutateCLIAndAddDecoyComment(t, path, tc.old, tc.replacement)
			validator, err := NewValidator(root)
			if err != nil {
				t.Fatal(err)
			}
			violations := validator.Validate(fixtureRegistry())
			if !containsViolation(violations, "F1", "cli", "invalid-ref") {
				t.Fatalf("violations = %#v; want top-level CLI disconnection rejection", violations)
			}
		})
	}
}

func TestValidatorTracksActualGenericCLIDispatch(t *testing.T) {
	tests := []struct {
		name        string
		old         string
		replacement string
	}{
		{name: "wrong catalog", old: `surfaceCommands[rest[0]]`, replacement: `otherCommands[rest[0]]`},
		{name: "wrong index", old: `surfaceCommands[rest[0]]`, replacement: `surfaceCommands["bgp"]`},
		{name: "delegate removed", old: `return cmdSurfaceWithStdin(cfg, spec, rest[1:], stdin, stdout, stderr)`, replacement: `return 2`},
		{name: "stdin discarded", old: `return cmdSurfaceWithStdin(cfg, spec, rest[1:], stdin, stdout, stderr)`, replacement: `return cmdSurface(cfg, spec, rest[1:], stdout, stderr)`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := fixtureRepo(t)
			path := filepath.Join(root, "internal", "cli", "cli.go")
			mutateCLIAndAddDecoyComment(t, path, tc.old, tc.replacement)
			validator, err := NewValidator(root)
			if err != nil {
				t.Fatal(err)
			}
			registry := fixtureRegistry()
			registry.Capabilities[0].CLI = Cell{Refs: []string{"cli:probectl bgp events"}}
			violations := validator.Validate(registry)
			if !containsViolation(violations, "F1", "cli", "invalid-ref") {
				t.Fatalf("violations = %#v; want generic CLI disconnection rejection", violations)
			}
		})
	}
}

func TestExplicitDeadCaseCannotFallThroughToGenericDispatcher(t *testing.T) {
	root := fixtureRepo(t)
	path := filepath.Join(root, "internal", "cli", "cli.go")
	mutateCLIAndAddDecoyComment(t, path, `return cmdLifecycle(cfg, rest[1:], stdout, stderr)`, `return 2`)
	validator, err := NewValidator(root)
	if err != nil {
		t.Fatal(err)
	}
	registry := fixtureRegistry()
	registry.Capabilities[0].CLI = Cell{Refs: []string{"cli:probectl lifecycle retention"}}
	violations := validator.Validate(registry)
	if !containsViolation(violations, "F1", "cli", "invalid-ref") {
		t.Fatalf("violations = %#v; want shadowing dead case rejection", violations)
	}
}

func TestExplicitHandlerMustReachSurfaceDispatcher(t *testing.T) {
	root := fixtureRepo(t)
	path := filepath.Join(root, "internal", "cli", "commands.go")
	writeFixtureMutation(t, path,
		`return cmdSurface(cfg, surfaceCommands["lifecycle"], args, stdout, stderr)`,
		`return 2`,
	)
	validator, err := NewValidator(root)
	if err != nil {
		t.Fatal(err)
	}
	registry := fixtureRegistry()
	registry.Capabilities[0].CLI = Cell{Refs: []string{"cli:probectl lifecycle retention"}}
	violations := validator.Validate(registry)
	if !containsViolation(violations, "F1", "cli", "invalid-ref") {
		t.Fatalf("violations = %#v; want disconnected explicit handler rejection", violations)
	}
}

func TestNMSImportStdinAwareCommandsReachTheirSurface(t *testing.T) {
	for _, mutation := range []struct {
		name, fallback string
		wantInvalid    bool
	}{
		{"valid", `return cmdSurfaceWithStdin(cfg, surfaceCommands["nms-import"], args, stdin, stdout, stderr)`, false},
		{"wrong surface", `return cmdSurfaceWithStdin(cfg, surfaceCommands["other"], args, stdin, stdout, stderr)`, true},
		{"stdin discarded", `return cmdSurfaceWithStdin(cfg, surfaceCommands["nms-import"], args, nil, stdout, stderr)`, true},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			root := fixtureRepo(t)
			writeFixtureMutation(t, filepath.Join(root, "internal", "cli", "cli.go"),
				`case "lifecycle":`,
				`case "nms-import": return cmdNMSImport(cfg, rest[1:], stdin, stdout, stderr); case "lifecycle":`)
			path := filepath.Join(root, "internal", "cli", "nms_import_export.go")
			body := `package cli
func cmdNMSImport(cfg Config, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
		if len(args) == 0 { return 2 }
		` + mutation.fallback + `
}`
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			validator, err := NewValidator(root)
			if err != nil {
				t.Fatal(err)
			}
			registry := fixtureRegistry()
			registry.Capabilities[0].CLI = Cell{Refs: []string{"cli:probectl nms-import export-page"}}
			if violations := validator.Validate(registry); containsViolation(violations, "F1", "cli", "invalid-ref") != mutation.wantInvalid {
				t.Fatalf("violations = %#v; invalid ref = %t", violations, mutation.wantInvalid)
			}
		})
	}
}

func TestExplicitHandlerCannotShadowOneAdvertisedOperation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		old         string
		replacement string
	}{
		{
			name:        "early return",
			old:         `func cmdLifecycle(cfg int, args []string, stdout, stderr int) int {`,
			replacement: `func cmdLifecycle(cfg int, args []string, stdout, stderr int) int { if len(args) > 0 && args[0] == "retention" { return 2 };`,
		},
		{
			name:        "argument rewrite",
			old:         `func cmdLifecycle(cfg int, args []string, stdout, stderr int) int {`,
			replacement: `func cmdLifecycle(cfg int, args []string, stdout, stderr int) int { if len(args) > 0 && args[0] == "retention" { args[0] = "deleted" };`,
		},
		{
			name:        "caller config rewrite",
			old:         `func cmdLifecycle(cfg int, args []string, stdout, stderr int) int {`,
			replacement: `func cmdLifecycle(cfg int, args []string, stdout, stderr int) int { if cfg == 1 { cfg = 0 };`,
		},
		{
			name:        "argument cleared by side effect",
			old:         `func cmdLifecycle(cfg int, args []string, stdout, stderr int) int {`,
			replacement: `func cmdLifecycle(cfg int, args []string, stdout, stderr int) int { if len(args) > 0 && args[0] == "retention" { clear(args) };`,
		},
		{
			name:        "argument rewritten through slice alias",
			old:         `func cmdLifecycle(cfg int, args []string, stdout, stderr int) int {`,
			replacement: `func cmdLifecycle(cfg int, args []string, stdout, stderr int) int { shadow := args; if cfg == 1 { shadow[0] = "deleted" };`,
		},
		{
			name:        "surface binding rewrite",
			old:         `return cmdSurface(cfg, surfaceCommands["lifecycle"], args, stdout, stderr)`,
			replacement: `spec := surfaceCommands["lifecycle"]; spec = surfaceCommands["other"]; return cmdSurface(cfg, spec, args, stdout, stderr)`,
		},
		{
			name:        "surface binding field rewrite",
			old:         `return cmdSurface(cfg, surfaceCommands["lifecycle"], args, stdout, stderr)`,
			replacement: `spec := surfaceCommands["lifecycle"]; if cfg == 1 { spec.Ops = surfaceCommands["other"].Ops }; return cmdSurface(cfg, spec, args, stdout, stderr)`,
		},
		{
			name:        "surface dispatcher locally shadowed",
			old:         `func cmdLifecycle(cfg int, args []string, stdout, stderr int) int {`,
			replacement: `func cmdLifecycle(cfg int, args []string, stdout, stderr int) int { cmdSurface := func(cfg, spec, args, stdout, stderr int) int { return 2 };`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fixtureRepo(t)
			path := filepath.Join(root, "internal", "cli", "commands.go")
			writeFixtureMutation(t, path, tc.old, tc.replacement)
			validator, err := NewValidator(root)
			if err != nil {
				t.Fatal(err)
			}
			registry := fixtureRegistry()
			registry.Capabilities[0].CLI = Cell{Refs: []string{"cli:probectl lifecycle retention"}}
			violations := validator.Validate(registry)
			if !containsViolation(violations, "F1", "cli", "invalid-ref") {
				t.Fatalf("violations = %#v; want operation-specific shadow rejection", violations)
			}
		})
	}
}

func TestExplicitCustomOperationCannotUseALocalCalleeSpoof(t *testing.T) {
	root := fixtureRepo(t)
	path := filepath.Join(root, "internal", "cli", "commands.go")
	writeFixtureMutation(t, path,
		`return cmdSurface(cfg, surfaceCommands["lifecycle"], args, stdout, stderr)`,
		`cmdLifecycleExport := lifecycleSubjectExport; return cmdLifecycleExport(cfg, args[1:], stdout, stderr)`,
	)
	validator, err := NewValidator(root)
	if err != nil {
		t.Fatal(err)
	}
	registry := fixtureRegistry()
	registry.Capabilities[0].CLI = Cell{Refs: []string{"cli:probectl lifecycle export"}}
	violations := validator.Validate(registry)
	if !containsViolation(violations, "F1", "cli", "invalid-ref") {
		t.Fatalf("violations = %#v; want local custom-callee spoof rejection", violations)
	}
}

func TestExplicitCustomOperationCalleeMustExecuteRequest(t *testing.T) {
	root := fixtureRepo(t)
	path := filepath.Join(root, "internal", "cli", "commands.go")
	writeFixtureMutation(t, path,
		`return cmdSurface(cfg, surfaceCommands["lifecycle"], args, stdout, stderr)`,
		`c := newClient(cfg); return lifecycleExport(c, args[1:], stdout, stderr)`,
	)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, []byte(`
func lifecycleExport(c int, args []string, stdout, stderr int) int {
	return 2
	if err := c.stream("GET", "/v1/lifecycle/export"); err != nil { return 1 }
	return 0
}
`)...)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	validator, err := NewValidator(root)
	if err != nil {
		t.Fatal(err)
	}
	registry := fixtureRegistry()
	registry.Capabilities[0].CLI = Cell{Refs: []string{"cli:probectl lifecycle export"}}
	violations := validator.Validate(registry)
	if !containsViolation(violations, "F1", "cli", "invalid-ref") {
		t.Fatalf("violations = %#v; want dead custom request callee rejection", violations)
	}
}

func TestExplicitCustomOperationPreservesCallerConfig(t *testing.T) {
	root := fixtureRepo(t)
	path := filepath.Join(root, "internal", "cli", "commands.go")
	writeFixtureMutation(t, path,
		`return cmdSurface(cfg, surfaceCommands["lifecycle"], args, stdout, stderr)`,
		`c := newClient(wrongConfig); return lifecycleExport(c, args[1:], stdout, stderr)`,
	)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, []byte(`
func lifecycleExport(c int, args []string, stdout, stderr int) int {
	if err := c.stream("GET", "/v1/lifecycle/export"); err != nil { return 1 }
	return 0
}
`)...)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	validator, err := NewValidator(root)
	if err != nil {
		t.Fatal(err)
	}
	registry := fixtureRegistry()
	registry.Capabilities[0].CLI = Cell{Refs: []string{"cli:probectl lifecycle export"}}
	violations := validator.Validate(registry)
	if !containsViolation(violations, "F1", "cli", "invalid-ref") {
		t.Fatalf("violations = %#v; want custom operation caller-config rejection", violations)
	}
}

func TestExplicitCustomOperationPreservesClientInsideCallee(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       string
		wantReject bool
	}{
		{name: "canonical handler", body: customCLIHandlerSpines["lifecycleExport"]},
		{
			name:       "client config erased",
			body:       strings.Replace(customCLIHandlerSpines["lifecycleExport"], "{", "{\n\tc.cfg = Config{}", 1),
			wantReject: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fixtureRepo(t)
			path := filepath.Join(root, "internal", "cli", "commands.go")
			writeFixtureMutation(t, path,
				`return cmdSurface(cfg, surfaceCommands["lifecycle"], args, stdout, stderr)`,
				`c := newClient(cfg); return lifecycleExport(c, args[1:], stdout, stderr)`,
			)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			data = append(data, []byte("\nfunc lifecycleExport(c int, args []string, stdout, stderr int) int "+tc.body+"\n")...)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			validator, err := NewValidator(root)
			if err != nil {
				t.Fatal(err)
			}
			registry := fixtureRegistry()
			registry.Capabilities[0].CLI = Cell{Refs: []string{"cli:probectl lifecycle export"}}
			rejected := containsViolation(validator.Validate(registry), "F1", "cli", "invalid-ref")
			if rejected != tc.wantReject {
				t.Fatalf("rejected = %v, want %v", rejected, tc.wantReject)
			}
		})
	}
}

func TestNestedTopLevelDispatcherDecoyIsRejected(t *testing.T) {
	root := fixtureRepo(t)
	path := filepath.Join(root, "internal", "cli", "cli.go")
	body := `package cli
func RunWithStdin(args []string) int {
	rest := args
	_ = func() { switch rest[0] { case "test": return } }
	return 2
}
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), "exact rest := fs.Args(), empty-command guard, switch tail is missing") {
		t.Fatalf("NewValidator error = %v, want nested dispatcher rejection", err)
	}
}

func TestUnreachableGenericDispatcherIsRejected(t *testing.T) {
	root := fixtureRepo(t)
	path := filepath.Join(root, "internal", "cli", "cli.go")
	writeFixtureMutation(t, path, `default: if spec`, `default: return 2; if spec`)
	validator, err := NewValidator(root)
	if err != nil {
		t.Fatal(err)
	}
	registry := fixtureRegistry()
	registry.Capabilities[0].CLI = Cell{Refs: []string{"cli:probectl bgp events"}}
	violations := validator.Validate(registry)
	if !containsViolation(violations, "F1", "cli", "invalid-ref") {
		t.Fatalf("violations = %#v; want unreachable generic dispatcher rejection", violations)
	}
}

func TestTopLevelCommandSwitchTailMustBeExactAndReachable(t *testing.T) {
	for _, replacement := range []string{
		`return 2; switch rest[0]`,
		`rest[0] = "help"; switch rest[0]`,
		`if true { return 2 }; switch rest[0]`,
	} {
		root := fixtureRepo(t)
		path := filepath.Join(root, "internal", "cli", "cli.go")
		writeFixtureMutation(t, path, `switch rest[0]`, replacement)
		if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), "top-level dispatcher") {
			t.Fatalf("NewValidator error = %v, want exact reachable dispatcher-tail rejection", err)
		}
	}
}

func TestTopLevelCommandPreludeCannotTerminateBeforeExactTail(t *testing.T) {
	for _, prefix := range []string{
		`return 2; `,
		`if cfg.JSON { return 2 }; `,
	} {
		root := fixtureRepo(t)
		path := filepath.Join(root, "internal", "cli", "cli.go")
		writeFixtureMutation(t, path, `rest := fs.Args()`, prefix+`rest := fs.Args()`)
		if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), "top-level dispatcher") {
			t.Fatalf("NewValidator error = %v, want unreachable dispatcher-tail rejection", err)
		}
	}
}

func TestTopLevelRootHelpPreludeMustRemainExact(t *testing.T) {
	for _, replacement := range []string{
		`if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") { usage(stdout, cfg.Locale); return 2 }`,
		`if len(args) > 0 { usage(stdout, cfg.Locale); return 0 }`,
	} {
		root := fixtureRepo(t)
		path := filepath.Join(root, "internal", "cli", "cli.go")
		writeFixtureMutation(t, path,
			`if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") { usage(stdout, cfg.Locale); return 0 }`,
			replacement)
		if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), "trusted config and flag-parser spine") {
			t.Fatalf("NewValidator error = %v, want root-help prelude rejection", err)
		}
	}
}

func TestCLIWorkloadProfilePreludeRejectsMisbinding(t *testing.T) {
	for _, profile := range []struct{ field, env, flag string }{
		{"RequestTimeout", "PROBECTL_CLI_REQUEST_TIMEOUT", "request-timeout"},
		{"DownloadTimeout", "PROBECTL_CLI_DOWNLOAD_TIMEOUT", "download-timeout"},
		{"MaxResponseBytes", "PROBECTL_CLI_MAX_RESPONSE_BYTES", "max-response-bytes"},
	} {
		for _, mutation := range []struct{ name, old, replacement string }{
			{"environment", `getenv("` + profile.env + `")`, `getenv("PROBECTL_WRONG_PROFILE")`},
			{"flag destination", `fs.StringVar(&cfg.` + profile.field + `, "` + profile.flag + `"`, `fs.StringVar(&cfg.Token, "` + profile.flag + `"`},
			{"flag default", `"` + profile.flag + `", cfg.` + profile.field + `,`, `"` + profile.flag + `", cfg.Token,`},
			{"flag name", `"` + profile.flag + `", cfg.` + profile.field + `,`, `"wrong-profile", cfg.` + profile.field + `,`},
		} {
			t.Run(profile.field+"/"+mutation.name, func(t *testing.T) {
				root := fixtureRepo(t)
				writeFixtureMutation(t, filepath.Join(root, "internal/cli/cli.go"), mutation.old, mutation.replacement)
				if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), "trusted config and flag-parser spine") {
					t.Fatalf("NewValidator error = %v, want workload profile prelude rejection", err)
				}
			})
		}
	}
}

func TestGenericDispatcherBodyMustBeExactDelegate(t *testing.T) {
	root := fixtureRepo(t)
	path := filepath.Join(root, "internal", "cli", "cli.go")
	writeFixtureMutation(t, path, `{ return cmdSurfaceWithStdin(cfg, spec, rest[1:], stdin, stdout, stderr) }`, `{ return 2; return cmdSurfaceWithStdin(cfg, spec, rest[1:], stdin, stdout, stderr) }`)
	validator, err := NewValidator(root)
	if err != nil {
		t.Fatal(err)
	}
	registry := fixtureRegistry()
	registry.Capabilities[0].CLI = Cell{Refs: []string{"cli:probectl bgp events"}}
	violations := validator.Validate(registry)
	if !containsViolation(violations, "F1", "cli", "invalid-ref") {
		t.Fatalf("violations = %#v; want non-exact generic delegate rejection", violations)
	}
}

func TestGenericCommandCalleeMustExecuteRawOperation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		old         string
		replacement string
		want        string
	}{
		{
			name:        "delegate deleted",
			old:         `return runRawOperationWithStdin(cfg, op, args[1:], stdin, stdout, stderr)`,
			replacement: `return 2`,
			want:        "directly return runRawOperationWithStdin",
		},
		{
			name:        "delegate unreachable",
			old:         `return runRawOperationWithStdin(cfg, op, args[1:], stdin, stdout, stderr)`,
			replacement: `return 2; return runRawOperationWithStdin(cfg, op, args[1:], stdin, stdout, stderr)`,
			want:        "directly return runRawOperationWithStdin",
		},
		{
			name:        "sensitive stdin discarded",
			old:         `body, err = readRequestBody(*bodyFile, stdin, limit, op.ExactJSON, op.AllowJSONArray)`,
			replacement: `body, err = readRequestBody(*bodyFile, bytes.NewReader(nil), limit, op.ExactJSON, op.AllowJSONArray)`,
			want:        "securely execute the tenant-scoped HTTP client request",
		},
		{
			name:        "usage signer pin registration removed",
			old:         `fs.StringVar(&cfg.ExpectedUsageFingerprint, "expected-fingerprint", "", "operator-published usage signer fingerprint (sha256:...)")`,
			replacement: `fs.StringVar(&discardedFingerprint, "expected-fingerprint", "", "operator-published usage signer fingerprint (sha256:...)")`,
			want:        "securely execute the tenant-scoped HTTP client request",
		},
		{
			name:        "usage signer pin validation bypassed",
			old:         `if fingerprintSet && !validUsageFingerprint(cfg.ExpectedUsageFingerprint) {`,
			replacement: `if false {`,
			want:        "securely execute the tenant-scoped HTTP client request",
		},
		{
			name:        "request unreachable",
			old:         `if err := newClient(cfg).do(op.Method, path, body, &raw);`,
			replacement: `return 2; if err := newClient(cfg).do(op.Method, path, body, &raw);`,
			want:        "securely execute the tenant-scoped HTTP client request",
		},
		{
			name:        "operation rewritten",
			old:         `if err := newClient(cfg).do(op.Method, path, body, &raw);`,
			replacement: `op = wrongOperation; if err := newClient(cfg).do(op.Method, path, body, &raw);`,
			want:        "securely execute the tenant-scoped HTTP client request",
		},
		{
			name:        "path rewritten through pointer alias",
			old:         `if err := newClient(cfg).do(op.Method, path, body, &raw);`,
			replacement: `pathAlias := &path; *pathAlias = "/v1/wrong-operation"; if err := newClient(cfg).do(op.Method, path, body, &raw);`,
			want:        "securely execute the tenant-scoped HTTP client request",
		},
		{
			name:        "path rewritten through call side effect",
			old:         `if err := newClient(cfg).do(op.Method, path, body, &raw);`,
			replacement: `fmt.Sscan("/v1/wrong-operation", &path); if err := newClient(cfg).do(op.Method, path, body, &raw);`,
			want:        "securely execute the tenant-scoped HTTP client request",
		},
		{
			name:        "request arguments rewritten",
			old:         `newClient(cfg).do(op.Method, path, body, &raw)`,
			replacement: `newClient(cfg).do(wrong.Method, "/v1/wrong", body, &raw)`,
			want:        "securely execute the tenant-scoped HTTP client request",
		},

		{
			name:        "exact response loses number precision",
			old:         `decoder.UseNumber()`,
			replacement: `decoder = json.NewDecoder(bytes.NewReader(raw))`,
			want:        "securely execute the tenant-scoped HTTP client request",
		},
		{
			name:        "exact file body becomes lossy",
			old:         `readRequestBody(*bodyFile, stdin, limit, op.ExactJSON, op.AllowJSONArray)`,
			replacement: `readRequestBody(*bodyFile, stdin, limit, false, op.AllowJSONArray)`,
			want:        "securely execute the tenant-scoped HTTP client request",
		},
		{
			name:        "CSV request replaces caller credentials",
			old:         `newClient(cfg).downloadFlowCSV(path, maxDownloadBytes, stdout)`,
			replacement: `newClient(Config{}).downloadFlowCSV(path, maxDownloadBytes, stdout)`,
			want:        "securely execute the tenant-scoped HTTP client request",
		},
		{
			name:        "CSV request ignores caller byte budget",
			old:         `newClient(cfg).downloadFlowCSV(path, maxDownloadBytes, stdout)`,
			replacement: `newClient(cfg).downloadFlowCSV(path, 1<<60, stdout)`,
			want:        "securely execute the tenant-scoped HTTP client request",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fixtureRepo(t)
			path := filepath.Join(root, "internal", "cli", "generic.go")
			writeFixtureMutation(t, path, tc.old, tc.replacement)
			if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewValidator error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestGenericCompatibilityWrappersMustReachStdinAwareSpines(t *testing.T) {
	for _, tc := range []struct {
		name        string
		old         string
		replacement string
		want        string
	}{
		{
			name:        "surface wrapper disconnected",
			old:         `return cmdSurfaceWithStdin(cfg, spec, args, bytes.NewReader(nil), stdout, stderr)`,
			replacement: `return 2`,
			want:        "cmdSurface must delegate to the stdin-aware dispatcher",
		},
		{
			name:        "raw wrapper disconnected",
			old:         `return runRawOperationWithStdin(cfg, op, args, bytes.NewReader(nil), stdout, stderr)`,
			replacement: `return 2`,
			want:        "runRawOperation must delegate to the stdin-aware request executor",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fixtureRepo(t)
			path := filepath.Join(root, "internal", "cli", "generic.go")
			writeFixtureMutation(t, path, tc.old, tc.replacement)
			if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewValidator error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestGenericGroupHelpGuardMustBeOfflineAndExact(t *testing.T) {
	for _, tc := range []struct {
		name, old, replacement string
	}{
		{"missing short flag", `args[0] == "-h"`, `args[0] == "-help"`},
		{"missing long flag", `args[0] == "--help"`, `args[0] == "--helpp"`},
		{"error output", `printSurfaceUsage(stdout, spec)`, `printSurfaceUsage(stderr, spec)`},
		{"error exit", `printSurfaceUsage(stdout, spec)
		return 0`, `printSurfaceUsage(stdout, spec)
		return 2`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fixtureRepo(t)
			path := filepath.Join(root, "internal", "cli", "generic.go")
			writeFixtureMutation(t, path, tc.old, tc.replacement)
			if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), "cmdSurfaceWithStdin must select spec.Ops[args[0]]") {
				t.Fatalf("NewValidator error = %v, want exact dispatcher rejection", err)
			}
		})
	}
}

func TestSpecialCLIDispatchRequiresArgsTagAndExecutableCase(t *testing.T) {
	tests := []struct {
		name        string
		old         string
		replacement string
	}{
		{name: "wrong switch tag", old: `switch args[0]`, replacement: `switch "never"`},
		{name: "empty label", old: `return runRawOperation()`, replacement: `return 2`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := fixtureRepo(t)
			path := filepath.Join(root, "internal", "cli", "commands.go")
			writeFixtureMutation(t, path, tc.old, tc.replacement)
			validator, err := NewValidator(root)
			if tc.name == "wrong switch tag" {
				if err == nil || !strings.Contains(err.Error(), "switch on args[0]") {
					t.Fatalf("NewValidator error = %v, want wrong-tag rejection", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			violations := validator.Validate(fixtureRegistry())
			if !containsViolation(violations, "F1", "cli", "invalid-ref") {
				t.Fatalf("violations = %#v; want empty special case rejection", violations)
			}
		})
	}
}

func TestSpecialCLIEntryAndCustomCalleeMustRemainReachable(t *testing.T) {
	for _, tc := range []struct {
		name        string
		old         string
		replacement string
	}{
		{
			name:        "special switch unreachable",
			old:         `c := newClient(cfg); switch args[0]`,
			replacement: `c := newClient(cfg); return 2; switch args[0]`,
		},
		{
			name:        "test create request unreachable",
			old:         `func testCreate(cfg, c int, args []string, stdout, stderr int) int {`,
			replacement: `func testCreate(cfg, c int, args []string, stdout, stderr int) int { return 2;`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fixtureRepo(t)
			path := filepath.Join(root, "internal", "cli", "commands.go")
			writeFixtureMutation(t, path, tc.old, tc.replacement)
			if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), "CLI dispatcher") {
				t.Fatalf("NewValidator error = %v, want unreachable special CLI rejection", err)
			}
		})
	}
}

func mutateCLIAndAddDecoyComment(t *testing.T, path, old, replacement string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	mutated := strings.Replace(string(data), old, replacement, 1)
	if mutated == string(data) {
		t.Fatalf("mutation did not find %q", old)
	}
	mutated += "\n// decoy deleted dispatcher text: " + old + "\n"
	if err := os.WriteFile(path, []byte(mutated), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNativeGenericRequestSpineMatchesShippingSource(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "../cli/generic.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if ok && fn.Name.Name == "runRawOperationWithStdin" {
			if !runRawOperationWithStdinExecutesRequest(fn.Body) {
				t.Fatal("exact native JSON and verified-download dispatcher is rejected by stale spine")
			}
			return
		}
	}
	t.Fatal("shipping raw dispatcher missing")
}

// The verified download is a separate HTTP path. Its actual caller,origin,
// allocation bounds,length,digest and stdout ordering remain part of the seal.
func TestGenericVerifiedCSVDelegateRejectsUnsafeMutations(t *testing.T) {
	for _, tc := range []struct{ name, old, replacement string }{
		{"profile uses replacement configuration", `policy, err := c.cfg.httpPolicy()`, `policy, err := (Config{}).httpPolicy()`},
		{"profile refusal ignored", `policy, err := c.cfg.httpPolicy()`, `policy, _ := c.cfg.httpPolicy(); var err error`},
		{"configured download deadline discarded", `hc.Timeout = policy.downloadTimeout`, `hc.Timeout = downloadTimeout`},
		{"wrong deadline profile", `hc.Timeout = policy.downloadTimeout`, `hc.Timeout = policy.requestTimeout`},
		{"response profile discarded", `readBufferedResponse(response, policy.responseBytes)`, `readBufferedResponse(response, maxBufferedResponseBody)`},
		{"default HTTP client", `hc := c.requestHTTPClient(target, false)`, `hc := http.DefaultClient`},
		{"caller origin discarded", `resolveAPIURL(c.cfg.BaseURL, path)`, `resolveAPIURL("https://untrusted.invalid", path)`},
		{"wrong request verb", `http.NewRequest(http.MethodGet, target.String(), nil)`, `http.NewRequest(http.MethodPost, target.String(), nil)`},
		{"unbounded body", `io.LimitReader(response.Body, maxBytes)`, `response.Body`},
		{"length verification removed", `if n != response.ContentLength {`, `if false {`},
		{"digest verification removed", `if !crypto.ConstantTimeEqual(digest, expected) {`, `if false {`},
		{"output precedes verification", `file, err := os.CreateTemp("", "probectl-flow-csv-download-*")`, `_, _ = io.Copy(output, response.Body); file, err := os.CreateTemp("", "probectl-flow-csv-download-*")`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fixtureRepo(t)
			writeFixtureMutation(t, filepath.Join(root, "internal/cli/flow_csv_download.go"), tc.old, tc.replacement)
			if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), "verified CSV download") {
				t.Fatalf("unsafe CSV delegate accepted or misclassified: %v", err)
			}
		})
	}
}
