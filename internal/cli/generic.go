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
	pathpkg "path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/ctlplne/probectl/internal/httpbody"
)

const maxSensitiveRequestBodyBytes int64 = 1 << 20

// wantsHelp reports whether args request help (a -h or --help token anywhere).
// CLI help must never dial the control plane (INV-07): a sub-command that let
// -h fall through to a positional path parameter would send a tenant-scoped
// request for "/-h", and one that ignored it would dial anyway. Handlers call
// this before building or sending any request and print usage instead.
func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

// printOperationUsage writes a concise, network-free usage line for one raw
// operation to the given writer (stdout on the -h path), so `probectl <group>
// <op> -h` and `probectl api <method> <path> -h` explain themselves without a
// request.
func printOperationUsage(w io.Writer, op apiOp) {
	fmt.Fprintf(w, "usage: %s %s", op.Method, op.Path)
	fmt.Fprint(w, " [--query k=v]")
	if isSignedDownloadRoute(op.Method, op.Path) {
		fmt.Fprint(w, " [--expected-fingerprint sha256:...]")
	}
	if op.SensitiveBody {
		fmt.Fprint(w, " --body-file <0600-file|->")
	} else if op.Method != http.MethodGet {
		fmt.Fprint(w, " [--body JSON | --body-file <0600-file|->]")
	}
	if op.SessionAuth {
		fmt.Fprint(w, " --session-cookie-file <0600-file>")
	}
	if op.VerifiedDownload {
		fmt.Fprint(w, " [--max-bytes N]")
	}
	if op.BrandRevision && op.Method == http.MethodPut {
		fmt.Fprint(w, " --revision N")
	}
	for _, name := range slices.Sorted(maps.Keys(op.BodyPairs)) {
		fmt.Fprintf(w, " [--%s k=v]", name)
	}
	fmt.Fprintln(w)
	if op.Description != "" {
		fmt.Fprintln(w, op.Description)
	}
}

func cmdAPIWithStdin(cfg Config, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if wantsHelp(args) {
		usage(stdout, cfg.Locale)
		return 0
	}
	if len(args) < 2 {
		fmt.Fprintln(stderr, "api: expected <method> <path>")
		return 2
	}
	method := strings.ToUpper(args[0])
	path := args[1]
	op := apiOp{Method: method, Path: path}
	if method == http.MethodPut && pathMatchesTemplate("/v1/entity-contexts/{context_id}/interface-role-policy", requestPath(path)) {
		profile := surfaceCommands["interface-roles"].Ops["set-policy"]
		op.ExactJSON, op.MaxBodyBytes = profile.ExactJSON, profile.MaxBodyBytes
	}
	if pathMatchesTemplate("/v1/entity-contexts/{context_id}/bgp-routing-bindings", requestPath(path)) {
		for _, profile := range surfaceCommands["routing-bindings"].Ops {
			if profile.Method == method {
				op.ExactJSON, op.MaxBodyBytes = profile.ExactJSON, profile.MaxBodyBytes
				break
			}
		}
	}
	if method == http.MethodGet && pathMatchesTemplate("/v1/explorer/flow-snapshots/{id}/csv", requestPath(path)) {
		op.VerifiedDownload = true
	}
	if providerOp, ok := sensitiveProviderOperation(method, cfg.BaseURL, path); ok {
		op.SensitiveBody = providerOp.SensitiveBody
	}
	return runRawOperationWithStdin(cfg, op, args[2:], stdin, stdout, stderr)
}

func cmdSurface(cfg Config, spec surfaceCommand, args []string, stdout, stderr io.Writer) int {
	return cmdSurfaceWithStdin(cfg, spec, args, bytes.NewReader(nil), stdout, stderr)
}

func cmdSurfaceWithStdin(cfg Config, spec surfaceCommand, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" {
		printSurfaceUsage(stderr, spec)
		return 2
	}
	if args[0] == "-h" || args[0] == "--help" {
		printSurfaceUsage(stdout, spec)
		return 0
	}
	op, ok := spec.Ops[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "%s: unknown subcommand %q\n", spec.Name, args[0])
		printSurfaceUsage(stderr, spec)
		return 2
	}
	if spec.Name == "alert" {
		warnIfAlertingInactive(cfg, stderr)
	}
	return runRawOperationWithStdin(cfg, op, args[1:], stdin, stdout, stderr)
}

func sensitiveProviderOperation(method, baseURL, requestTarget string) (apiOp, bool) {
	if operation, ok := sensitiveProviderOperationPath(method, requestTarget); ok {
		return operation, true
	}
	target, err := composeAPIURL(baseURL, requestTarget)
	if err != nil {
		return apiOp{}, false
	}
	return sensitiveProviderOperationURL(method, target)
}

func sensitiveProviderOperationURL(method string, target *url.URL) (apiOp, bool) {
	if target == nil {
		return apiOp{}, false
	}
	return sensitiveProviderOperationPath(method, target.Path)
}

func sensitiveProviderOperationPath(method, path string) (apiOp, bool) {
	// The generic client appends paths to its configured origin. Treat a
	// network-path-looking spelling (//provider/...) as the same origin-relative
	// route before classification; otherwise net/url interprets "provider" as a
	// host and an argv body could bypass the credential-bearing operation rule.
	// The HTTP request path may still be normalized by a server or proxy later,
	// so the stricter classification has to happen here, before reading --body.
	if strings.HasPrefix(path, "//") {
		path = "/" + strings.TrimLeft(path, "/")
	}
	parsed, err := url.Parse(path)
	if err != nil || parsed.IsAbs() || parsed.Host != "" {
		return apiOp{}, false
	}
	// URL.Path is percent-decoded by net/url. Make every origin-relative
	// spelling root-relative before cleaning it: when BaseURL ends in '/', a raw
	// path such as "provider/v1/auth/login" or "../provider/v1/auth/login"
	// concatenates into the protected route even though it omitted the leading
	// slash. Classify that spelling conservatively before any argv body is read.
	canonicalPath := pathpkg.Clean("/" + strings.TrimLeft(parsed.Path, "/"))
	if method == http.MethodPost && canonicalPath == "/v1/nms-imports/sources" {
		return apiOp{Method: method, Path: canonicalPath, SensitiveBody: true}, true
	}
	if method == http.MethodPost && strings.HasPrefix(canonicalPath, "/v1/nms-imports/") {
		parts := strings.Split(strings.TrimPrefix(canonicalPath, "/v1/nms-imports/"), "/")
		if len(parts) == 2 && parts[0] != "" && parts[1] == "export-pages" {
			return apiOp{Method: method, Path: canonicalPath, SensitiveBody: true,
				ExactJSON: true, AllowJSONArray: true, MaxBodyBytes: 64 << 20}, true
		}
	}
	for _, op := range surfaceCommands["provider"].Ops {
		if op.SensitiveBody && strings.EqualFold(op.Method, method) && op.Path == canonicalPath {
			return op, true
		}
	}
	return apiOp{}, false
}

// warnIfAlertingInactive makes every alert-group command honest about an inert
// evaluator. The status probe is read-only and tenant-scoped. Failure to read
// status does not block the requested operation, and warnings stay on stderr so
// --json stdout remains machine-parseable.
func warnIfAlertingInactive(cfg Config, stderr io.Writer) {
	var status struct {
		AlertingActive *bool  `json:"alerting_active"`
		Warning        string `json:"warning"`
	}
	if err := newClient(cfg).do(http.MethodGet, "/v1/alerts", nil, &status); err != nil || status.AlertingActive == nil || *status.AlertingActive {
		return
	}
	message := strings.TrimSpace(status.Warning)
	if message == "" {
		message = "ALERTING INACTIVE: stored rules are not evaluated; configure a query-capable TSDB backend (see docs/alerting.md#evaluation-loop)"
	}
	fmt.Fprintln(stderr, "WARNING: "+message)
}

func runRawOperation(cfg Config, op apiOp, args []string, stdout, stderr io.Writer) int {
	return runRawOperationWithStdin(cfg, op, args, bytes.NewReader(nil), stdout, stderr)
}

func runRawOperationWithStdin(cfg Config, op apiOp, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if wantsHelp(args) {
		printOperationUsage(stdout, op)
		return 0
	}
	path := op.Path
	// ArgName names the positional path parameters in order ("id" or
	// "id,role"); each consumes one leading argument (DPR-027).
	for _, name := range op.argNames() {
		if len(args) == 0 {
			fmt.Fprintf(stderr, "%s: missing <%s>\n", op.Path, name)
			return 2
		}
		path = strings.ReplaceAll(path, "{"+name+"}", url.PathEscape(args[0]))
		args = args[1:]
	}

	fs := flag.NewFlagSet(op.Method+" "+op.Path, flag.ContinueOnError)
	fs.SetOutput(stderr)
	bodyRaw := fs.String("body", op.Sends, "JSON request body")
	bodyFile := fs.String("body-file", "", "JSON request body path; - reads stdin (sensitive bodies require a 0600 file or stdin)")
	var brandRevisionValue string
	if op.BrandRevision && op.Method == http.MethodPut {
		fs.StringVar(&brandRevisionValue, "revision", "", "revision from provider brand")
	}
	query := queryFlag{}
	fs.Var(&query, "query", "query parameter k=v (repeatable)")
	if isSignedDownloadRoute(op.Method, path) {
		fs.StringVar(&cfg.ExpectedUsageFingerprint, "expected-fingerprint", "", "operator-published usage signer fingerprint (sha256:...)")
	}
	pairs := registerBodyPairs(fs, op)
	var maxDownloadBytes int64 = 256 << 20
	if op.VerifiedDownload {
		fs.Int64Var(&maxDownloadBytes, "max-bytes", maxDownloadBytes, "maximum prepared CSV bytes; raise to match the operator's export budget")
	}
	sessionCookieFile := cfg.SessionCookieFile
	if op.SessionAuth {
		fs.StringVar(&sessionCookieFile, "session-cookie-file", cfg.SessionCookieFile,
			"owner-only file holding the tenant user's probectl session cookie (env PROBECTL_SESSION_COOKIE_FILE)")
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(fs.Args()) > 0 {
		fmt.Fprintf(stderr, "unexpected args: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	var bodySet, bodyFileSet, fingerprintSet bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "body":
			bodySet = true
		case "body-file":
			bodyFileSet = true
		case "expected-fingerprint":
			fingerprintSet = true
		}
	})
	if fingerprintSet && !validUsageFingerprint(cfg.ExpectedUsageFingerprint) {
		fmt.Fprintln(stderr, "--expected-fingerprint must be sha256: followed by 64 lowercase hex digits")
		return 2
	}
	if bodySet && bodyFileSet {
		fmt.Fprintln(stderr, "--body and --body-file cannot be combined")
		return 2
	}
	if op.SensitiveBody {
		if bodySet {
			fmt.Fprintln(stderr, "credential-bearing request refuses --body; use --body-file <0600-file|->")
			return 2
		}
		if !bodyFileSet || strings.TrimSpace(*bodyFile) == "" {
			fmt.Fprintln(stderr, "credential-bearing request requires --body-file <0600-file|->")
			return 2
		}
	}
	path = withQueryValues(path, query)
	// Resolve and enforce the transport/origin policy before reading any request
	// body. This keeps credentials out of memory when the target is malformed,
	// changes authority, or would use plaintext transport off loopback.
	if _, err := resolveAPIURL(cfg.BaseURL, path); err != nil {
		fmt.Fprintln(stderr, "API request target is unsafe: "+err.Error())
		return 2
	}
	if op.SessionAuth {
		cookie, err := loadSessionCookie(sessionCookieFile)
		if err != nil {
			fmt.Fprintln(stderr, op.Path+": "+err.Error())
			return 2
		}
		cfg.SessionCookie = cookie
	}
	var (
		body any
		err  error
	)
	if bodyFileSet {
		limit := maxSensitiveRequestBodyBytes
		if op.MaxBodyBytes > 0 {
			limit = op.MaxBodyBytes
		}
		body, err = readRequestBody(*bodyFile, stdin, limit, op.ExactJSON, op.AllowJSONArray)
	} else {
		if op.ExactJSON && strings.TrimSpace(*bodyRaw) != "" {
			body, err = parseExactBody([]byte(*bodyRaw), op.MaxBodyBytes, op.AllowJSONArray)
		} else {
			body, err = parseBody(*bodyRaw)
		}
	}
	if err != nil {
		label := "--body"
		if bodyFileSet {
			label = "--body-file"
		}
		fmt.Fprintln(stderr, "invalid "+label+": "+err.Error())
		return 2
	}
	if body, err = mergeBodyPairs(body, op, pairs); err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 2
	}
	if op.VerifiedDownload {
		if body != nil || maxDownloadBytes < 1 {
			fmt.Fprintln(stderr, "CSV download needs no body and a positive --max-bytes budget")
			return 2
		}
		if err := newClient(cfg).downloadFlowCSV(path, maxDownloadBytes, stdout); err != nil {
			return fail(stderr, err)
		}
		return 0
	}
	var out any
	if op.BrandRevision {
		out, err = runBrandOperation(cfg, op.Method, path, body, brandRevisionValue)
		if err != nil {
			return fail(stderr, err)
		}
	} else if op.ExactJSON {
		var raw json.RawMessage
		if err := newClient(cfg).do(op.Method, path, body, &raw); err != nil {
			return fail(stderr, err)
		}
		if len(raw) > 0 {
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.UseNumber()
			if err := decoder.Decode(&out); err != nil {
				return fail(stderr, err)
			}
		}
	} else if err := newClient(cfg).do(op.Method, path, body, &out); err != nil {
		if reportErr, ok := err.(*unverifiedEraseReportError); ok {
			if _, writeErr := stdout.Write(reportErr.body); writeErr != nil {
				return fail(stderr, writeErr)
			}
		}
		return fail(stderr, err)
	}
	if code := printGenericColumns(stdout, out, cfg.JSON, op.Method, op.Columns); code != 0 {
		return code
	}
	// The output is printed either way — the operator needs the detail — and only
	// the exit status changes, so a script can branch on it.
	if verdictIsFalse(op.VerdictField, out) {
		fmt.Fprintln(stderr, op.VerdictField+"=false: the server answered successfully and the answer is a finding")
		return 1
	}
	return 0
}

func runBrandOperation(cfg Config, method, path string, body any, requested string) (any, error) {
	var revision brandRevision
	if method == http.MethodPut {
		if body == nil || !validBrandRevision(requested) {
			return nil, fmt.Errorf("provider set-brand requires a complete JSON body and --revision from provider brand")
		}
		revision.ifMatch = strconv.Quote(requested)
	}
	var brand json.RawMessage
	if err := newClient(cfg).doVersioned(method, path, body, &brand, &revision); err != nil {
		return nil, err
	}
	value, err := strconv.Unquote(revision.etag)
	if err != nil || !validBrandRevision(value) || revision.etag != strconv.Quote(value) || len(brand) == 0 {
		return nil, fmt.Errorf("provider response omitted a valid brand or strong revision")
	}
	return map[string]any{"revision": value, "brand": brand}, nil
}

func validBrandRevision(value string) bool {
	n, err := strconv.ParseInt(value, 10, 64)
	return err == nil && n >= 0 && strconv.FormatInt(n, 10) == value
}

// verdictIsFalse reports whether the response's named boolean field is present
// and false. A missing field is not a finding: absent is not the same as false,
// and inventing a failure from a missing key would make the gate lie the other way.
func verdictIsFalse(field string, out any) bool {
	if field == "" {
		return false
	}
	obj, ok := out.(map[string]any)
	if !ok {
		return false
	}
	v, present := obj[field]
	if !present {
		return false
	}
	b, isBool := v.(bool)
	return isBool && !b
}

func readRequestBody(filename string, stdin io.Reader, limit int64, exact, allowArray bool) (any, error) {
	var (
		raw []byte
		err error
	)
	if filename == "-" {
		if stdin == nil {
			return nil, fmt.Errorf("stdin is unavailable")
		}
		raw, err = httpbody.ReadLimited(stdin, limit)
		if err != nil {
			if err == httpbody.ErrTooLarge {
				return nil, fmt.Errorf("stdin exceeds %d-byte limit", limit)
			}
			return nil, fmt.Errorf("read stdin: %w", err)
		}
	} else {
		if strings.TrimSpace(filename) == "" {
			return nil, fmt.Errorf("path is required")
		}
		raw, err = readOwnerOnlyCLIFile(filename, limit)
		if err != nil {
			return nil, err
		}
	}
	defer clearBytes(raw)
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, fmt.Errorf("request body is empty")
	}
	if exact {
		return parseExactBody(raw, limit, allowArray)
	}
	var body any
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, err
	}
	if _, ok := body.(map[string]any); !ok {
		return nil, fmt.Errorf("request body must be one JSON object")
	}
	return body, nil
}

// parseExactBody copies the validated bytes before the caller wipes its input.
// JSON numbers (including optimistic versions) never pass through float64.
func parseExactBody(raw []byte, limit int64, allowArray bool) (any, error) {
	if limit <= 0 {
		limit = maxSensitiveRequestBodyBytes
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("request exceeds %d-byte limit", limit)
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || (raw[0] != '{' && (!allowArray || raw[0] != '[')) || !json.Valid(raw) {
		if allowArray {
			return nil, fmt.Errorf("request body must be one JSON object or array")
		}
		return nil, fmt.Errorf("request body must be one JSON object")
	}
	return append(json.RawMessage{}, raw...), nil
}

func parseBody(raw string) (any, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func withQuery(path string, params map[string]string) string {
	if len(params) == 0 {
		return path
	}
	u, err := url.Parse(path)
	if err != nil {
		return path
	}
	q := u.Query()
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		q.Set(k, params[k])
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// registerBodyPairs adds op's k=v body flags to fs, keyed by flag name.
func registerBodyPairs(fs *flag.FlagSet, op apiOp) map[string]*queryFlag {
	pairs := map[string]*queryFlag{}
	for name, field := range op.BodyPairs {
		pairs[name] = &queryFlag{}
		fs.Var(pairs[name], name, "k=v entry of the request body's "+field+" object (repeatable)")
	}
	return pairs
}

// mergeBodyPairs writes the k=v flags into their body object fields. A key
// given twice, or one the body already sets, is refused rather than guessed.
func mergeBodyPairs(body any, op apiOp, pairs map[string]*queryFlag) (any, error) {
	for name, values := range pairs {
		if len(*values) == 0 {
			continue
		}
		object, ok := body.(map[string]any)
		if !ok && body != nil {
			return nil, fmt.Errorf("--%s needs a JSON object body", name)
		}
		if object == nil {
			object = map[string]any{}
		}
		field, _ := object[op.BodyPairs[name]].(map[string]any)
		if field == nil {
			if object[op.BodyPairs[name]] != nil {
				return nil, fmt.Errorf("--%s needs body field %q to be an object", name, op.BodyPairs[name])
			}
			field = map[string]any{}
		}
		for key, given := range *values {
			if _, set := field[key]; set || len(given) != 1 {
				return nil, fmt.Errorf("--%s %s is given more than once", name, key)
			}
			field[key] = given[0]
		}
		object[op.BodyPairs[name]] = field
		body = object
	}
	return body, nil
}

// queryFlag preserves repeated keys. Flow exploration uses repeated
// filter=field:value values, so collapsing --query into a map would silently
// discard every chip except the last one.
type queryFlag map[string][]string

func (q *queryFlag) String() string { return "" }

func (q *queryFlag) Set(v string) error {
	i := strings.IndexByte(v, '=')
	if i <= 0 {
		return fmt.Errorf("expected k=v, got %q", v)
	}
	if *q == nil {
		*q = queryFlag{}
	}
	key := v[:i]
	(*q)[key] = append((*q)[key], v[i+1:])
	return nil
}

func withQueryValues(path string, params queryFlag) string {
	if len(params) == 0 {
		return path
	}
	u, err := url.Parse(path)
	if err != nil {
		return path
	}
	q := u.Query()
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, value := range params[key] {
			q.Add(key, value)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func printGeneric(w io.Writer, v any, jsonOut bool, method string) int {
	return printGenericColumns(w, v, jsonOut, method, nil)
}

// printGenericColumns renders a collection with the operation's declared
// columns (DPR-040) or, without any, the generic ID/NAME/STATUS/SUMMARY table.
func printGenericColumns(w io.Writer, v any, jsonOut bool, method string, columns []string) int {
	if raw, ok := v.(rawBody); ok {
		// A download goes out exactly as served, with or without --json.
		if _, err := w.Write(raw); err != nil {
			return 1
		}
		return 0
	}
	if v == nil {
		if method == http.MethodDelete {
			fmt.Fprintln(w, "ok")
		}
		return 0
	}
	if jsonOut {
		return printJSON(w, v)
	}
	if m, ok := v.(map[string]any); ok {
		if items, ok := m["items"].([]any); ok {
			switch why := nobodyLooked(m); {
			case len(items) == 0 && why != "":
				fmt.Fprintln(w, "No items: "+why)
			case len(columns) > 0:
				printColumnItems(w, items, columns)
			default:
				printGenericItems(w, items)
			}
			return 0
		}
	}
	return printJSON(w, v)
}

// nobodyLooked says why an empty list is no good news: what fills it does not run, or has nothing to compare with.
func nobodyLooked(answer map[string]any) string {
	for _, key := range slices.Sorted(maps.Keys(answer)) {
		if strings.HasSuffix(key, "_running") && answer[key] == false {
			return "nothing looks for them now (" + key + " is false)."
		}
	}
	if origins, ok := answer["signed_origins"].(map[string]any); ok && answer["compared"] != nil && origins["current"] == false {
		if made := cellString(origins["as_of"]); made != "" {
			return "the routes were not compared, because the list of signed origins was made at " + made + " and is too old."
		}
		return "the routes were not compared, because there is no list of signed origins."
	}
	return ""
}

// nestedColumn is a column of objects, with the fields of them that a table shows, such as neighbors(address,asn).
var nestedColumn = regexp.MustCompile(`^(\w+)\((.+)\)$`)

// column returns the key of a declared column, its header, and the fields that it shows of nested objects.
func column(declared string) (key, header string, fields []string) {
	key = declared
	if nested := nestedColumn.FindStringSubmatch(declared); nested != nil {
		key, fields = nested[1], strings.Split(nested[2], ",")
	}
	header = strings.ToUpper(strings.TrimSuffix(key, "_at"))
	if len(fields) > 0 {
		header += " (" + strings.ToUpper(strings.Join(fields, " ")) + ")"
	}
	return key, header, fields
}

// nestedCell prints the chosen fields of each object in a list.
func nestedCell(v any, fields []string) string {
	list, _ := v.([]any)
	parts := make([]string, 0, len(list))
	for _, item := range list {
		m, _ := item.(map[string]any)
		var values []string
		for _, f := range fields {
			if text := cellString(m[f]); text != "" {
				values = append(values, text)
			}
		}
		parts = append(parts, strings.Join(values, " "))
	}
	return strings.Join(parts, ", ")
}

// printColumnItems prints one row per item with exactly the declared keys;
// nested values are JSON so nothing is silently dropped.
func printColumnItems(w io.Writer, items []any, columns []string) {
	if len(items) == 0 {
		fmt.Fprintln(w, "No items.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	headers := make([]string, len(columns))
	for i, c := range columns {
		_, headers[i], _ = column(c)
	}
	fmt.Fprintln(tw, strings.Join(headers, "\t"))
	for _, item := range items {
		m, _ := item.(map[string]any)
		cells := make([]string, len(columns))
		for i, c := range columns {
			if key, _, fields := column(c); len(fields) > 0 {
				cells[i] = clean(nestedCell(m[key], fields))
			} else {
				cells[i] = clean(cellString(m[key]))
			}
		}
		fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	_ = tw.Flush()
}

// fractionalTime matches a UTC timestamp with a fraction of a second, which a
// table leaves out; --json keeps it.
var fractionalTime = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\.\d+Z$`)

func cellString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return fractionalTime.ReplaceAllString(x, "${1}Z")
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case []any:
		parts := make([]string, len(x))
		for i, item := range x {
			// A list of claims reads as the values they claim.
			if m, ok := item.(map[string]any); ok && m["value"] != nil {
				item = m["value"]
			}
			parts[i] = cellString(item)
		}
		return strings.Join(parts, ", ")
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return fmt.Sprint(x)
		}
		return string(b)
	}
}

func printGenericItems(w io.Writer, items []any) {
	if len(items) == 0 {
		fmt.Fprintln(w, "No items.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSTATUS\tSUMMARY")
	for _, item := range items {
		m, _ := item.(map[string]any)
		id, name, status, summary := genericDisplayFields(m)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", clean(id), clean(name), clean(status), clean(summary))
	}
	_ = tw.Flush()
}

func genericDisplayFields(m map[string]any) (id, name, status, summary string) {
	// Flow aggregates expose observation multiplicity explicitly. It is a
	// distinct count of tenant-local exporter identities, never a claim that
	// packets or conversations were deduplicated.
	if observation := flowExporterObservation(m); observation != "" {
		id = firstString(m, "key")
		name = strings.Join(nonEmptyStrings(id, firstString(m, "detail")), " -> ")
		// The volume is what a top-talkers table is for; it used to appear
		// only in --json.
		summary = strings.Join(nonEmptyStrings(flowVolume(m), observation), "; ")
		return id, name, status, summary
	}
	// Flow quality receipts use exporter + protocol as their tenant-local
	// identity. Keep the allowlisted reason and safe action visible without
	// inventing a synthetic ID or exposing any decoded flow field.
	if exporter := firstString(m, "exporter_address"); exporter != "" {
		id = firstString(m, "agent_id")
		name = strings.Join(nonEmptyStrings(firstString(m, "agent_id"), exporter), " @ ")
		status = firstString(m, "state")
		summary = strings.Join(nonEmptyStrings(
			firstString(m, "protocol"),
			firstString(m, "reason"),
			firstString(m, "next_action"),
		), " / ")
		return id, name, status, summary
	}
	// Collection outcomes deliberately have no synthetic global ID: their
	// tenant-local identity is agent + configured target + protocol. Preserve
	// that evidence in the human table without changing the stable JSON shape.
	if target := firstString(m, "configured_target"); target != "" {
		id = firstString(m, "agent_id")
		name = target
		status = firstString(m, "state")
		summary = strings.Join(nonEmptyStrings(
			firstString(m, "protocol"),
			firstString(m, "reason"),
			firstString(m, "next_action"),
		), " / ")
		return id, name, status, summary
	}
	id = firstString(m, "id", "window_id", "answer_id", "name")
	name = firstString(m, "name", "title", "target", "service")
	status = firstString(m, "status", "severity", "state", "confidence")
	summary = firstString(m, "summary", "description", "root_cause", "model")
	return id, name, status, summary
}

// flowVolume is a flow aggregate's bytes, packets and flows in words.
func flowVolume(m map[string]any) string {
	bytesN, okB := m["bytes"].(float64)
	packets, okP := m["packets"].(float64)
	flows, okF := m["flows"].(float64)
	if !okB && !okP && !okF {
		return ""
	}
	return fmt.Sprintf("%s, %.0f packets, %.0f flows", humanBytes(uint64(bytesN)), packets, flows)
}

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func flowExporterObservation(m map[string]any) string {
	value, ok := m["exporter_count"]
	if !ok {
		return ""
	}
	var count uint64
	switch n := value.(type) {
	case float64:
		if n < 0 {
			return ""
		}
		count = uint64(n)
	case int:
		if n < 0 {
			return ""
		}
		count = uint64(n)
	case uint64:
		count = n
	default:
		return ""
	}
	if count == 0 {
		return "exporter identity unavailable"
	}
	noun := "exporters"
	if count == 1 {
		noun = "exporter"
	}
	return fmt.Sprintf("observed by %d %s", count, noun)
}

func nonEmptyStrings(values ...string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch x := v.(type) {
			case string:
				return x
			case fmt.Stringer:
				return x.String()
			}
		}
	}
	return ""
}

func printSurfaceUsage(w io.Writer, spec surfaceCommand) {
	fmt.Fprintf(w, "%s — %s\n\n", spec.Name, spec.Summary)
	if len(spec.Ops) == 1 {
		// One argument-free read: say exactly what to run rather than leave a
		// bare `probectl me` looking like it did nothing.
		for name, op := range spec.Ops {
			if op.Method == http.MethodGet && len(op.argNames()) == 0 {
				fmt.Fprintf(w, "Run: probectl %s %s\n\n", spec.Name, name)
			}
		}
	}
	fmt.Fprintln(w, "Subcommands:")
	names := make([]string, 0, len(spec.Ops))
	for name := range spec.Ops {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		op := spec.Ops[name]
		arg := ""
		for _, name := range op.argNames() {
			arg += " <" + name + ">"
		}
		fmt.Fprintf(w, "  %-18s %s %s\n", name+arg, op.Method, op.Path)
	}
	fmt.Fprintln(w, "\nFlags: --query k=v (repeatable), --body JSON, global --json")
	for _, op := range spec.Ops {
		if op.SensitiveBody {
			fmt.Fprintln(w, "Credential-bearing operations require --body-file <0600-file|->; inline --body is refused. Stdin is preserved on this secure path.")
			break
		}
	}
}
