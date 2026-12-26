// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package cli implements the probectl command-line interface for the
// control-plane /v1 API. run is the testable entry point; cmd/probectl is a thin
// wrapper around it.
package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/httpbody"
	"github.com/ctlplne/probectl/internal/i18n"
)

// Config is the resolved CLI configuration (flags override environment).
type Config struct {
	BaseURL string
	Token   string
	Tenant  string
	JSON    bool
	Locale  string
	// SessionCookieFile is the owner-only file used by investigation commands
	// that require an MFA-bearing browser/OIDC session rather than a bearer
	// token. SessionCookie exists only in memory after that file is read.
	SessionCookieFile string
	SessionCookie     string
	// CAFile is a PEM bundle that verifies the control plane's certificate
	// (DPR-077). Enterprises front probectl with a private CA; Go on macOS
	// ignores SSL_CERT_FILE, so without this knob the CLI could only reach a
	// control plane whose issuer is in the OS trust store.
	CAFile string
	// Operator HTTP admission, expressed as flag/environment strings and
	// validated before network IO; empty retains the existing finite defaults.
	RequestTimeout, DownloadTimeout, MaxResponseBytes string
	// ExpectedUsageFingerprint pins the operator-published signer for one
	// usage export. Empty means signature integrity only, not signer identity.
	ExpectedUsageFingerprint string
}

// run executes one CLI invocation and returns a process exit code. It is pure
// with respect to its arguments, environment accessor, and writers, so it is
// straightforward to test.
func runCLI(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	return RunWithStdin(args, getenv, bytes.NewReader(nil), stdout, stderr)
}

// RunWithStdin is run with an explicit input stream. Dashboard manifest import
// uses it for Unix-friendly pipelines while run remains source-compatible for
// embedders and existing tests.
func RunWithStdin(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	cfg := Config{
		BaseURL: envOr(getenv, "PROBECTL_API_URL", "https://localhost:8443"),
		Token:   getenv("PROBECTL_API_TOKEN"),
		Tenant:  getenv("PROBECTL_TENANT"),
		Locale:  i18n.Resolve(getenv("PROBECTL_LOCALE")),
		SessionCookieFile: getenv(
			"PROBECTL_SESSION_COOKIE_FILE",
		),
		CAFile:           getenv("PROBECTL_CA_FILE"),
		RequestTimeout:   getenv("PROBECTL_CLI_REQUEST_TIMEOUT"),
		DownloadTimeout:  getenv("PROBECTL_CLI_DOWNLOAD_TIMEOUT"),
		MaxResponseBytes: getenv("PROBECTL_CLI_MAX_RESPONSE_BYTES"),
	}
	// --json may appear anywhere; strip it before flag parsing.
	args, cfg.JSON = extractBoolFlag(args, "--json")
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		usage(stdout, cfg.Locale)
		return 0
	}

	fs := flag.NewFlagSet("probectl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { usage(stderr, cfg.Locale) }
	fs.StringVar(&cfg.BaseURL, "url", cfg.BaseURL, "control-plane API base URL (env PROBECTL_API_URL)")
	fs.StringVar(&cfg.Token, "token", cfg.Token, "API auth token, sent as Bearer (env PROBECTL_API_TOKEN)")
	fs.StringVar(&cfg.Tenant, "tenant", cfg.Tenant, "tenant UUID, sent as X-Probectl-Tenant (env PROBECTL_TENANT)")
	fs.StringVar(&cfg.CAFile, "ca-file", cfg.CAFile, "PEM CA bundle that verifies the control plane's certificate (env PROBECTL_CA_FILE); default: the OS trust store")
	fs.StringVar(&cfg.RequestTimeout, "request-timeout", cfg.RequestTimeout, "positive HTTP request duration (env PROBECTL_CLI_REQUEST_TIMEOUT; default: route budget)")
	fs.StringVar(&cfg.DownloadTimeout, "download-timeout", cfg.DownloadTimeout, "positive download duration (env PROBECTL_CLI_DOWNLOAD_TIMEOUT; default: 15m)")
	fs.StringVar(&cfg.MaxResponseBytes, "max-response-bytes", cfg.MaxResponseBytes, "positive complete JSON response byte admission (env PROBECTL_CLI_MAX_RESPONSE_BYTES; default: 33554432)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	rest := fs.Args()
	if len(rest) == 0 {
		usage(stderr, cfg.Locale)
		return 2
	}

	switch rest[0] {
	case "help", "-h", "--help":
		usage(stdout, cfg.Locale)
		return 0
	case "version":
		if cfg.JSON {
			return printJSON(stdout, buildInfo())
		}
		fmt.Fprintln(stdout, "probectl "+buildVersion())
		return 0
	case "test":
		return cmdTest(cfg, rest[1:], stdout, stderr)
	case "agent":
		return cmdAgent(cfg, rest[1:], stdout, stderr)
	case "vantage":
		return cmdVantage(rest[1:], stdin, stdout, stderr)
	case "install":
		return cmdInstall(cfg, rest[1:], stdout, stderr)
	case "lifecycle":
		return cmdLifecycle(cfg, rest[1:], stdout, stderr)
	case "dashboard-report":
		return cmdDashboardReport(cfg, rest[1:], stdin, stdout, stderr)
	case "dashboard":
		return cmdDashboard(cfg, rest[1:], stdin, stdout, stderr)
	case "device":
		return cmdDevice(cfg, rest[1:], stdout, stderr)
	case "nms-import":
		return cmdNMSImport(cfg, rest[1:], stdin, stdout, stderr)
	case "dnstap":
		return cmdDNSTap(rest[1:], stdout, stderr)
	case "ai":
		return cmdAI(cfg, rest[1:], stdout, stderr)
	case "audit":
		return cmdAudit(cfg, rest[1:], stdin, stdout, stderr)
	case "incident":
		return cmdIncident(cfg, rest[1:], stdin, stdout, stderr)
	case "cost":
		return cmdCost(cfg, rest[1:], stdin, stdout, stderr)
	case "api":
		return cmdAPIWithStdin(cfg, rest[1:], stdin, stdout, stderr)
	case "verify-bundle":
		return cmdVerifyBundle(cfg, rest[1:], stdout, stderr)
	case "opendata":
		return cmdOpenData(cfg, rest[1:], stdin, stdout, stderr)
	default:
		if spec, ok := surfaceCommands[rest[0]]; ok {
			return cmdSurfaceWithStdin(cfg, spec, rest[1:], stdin, stdout, stderr)
		}
		fmt.Fprintln(stderr, i18n.T(cfg.Locale, "cli.error.unknown", map[string]string{
			"command": fmt.Sprintf("%q", rest[0]),
		}))
		usage(stderr, cfg.Locale)
		return 2
	}
}

func usage(w io.Writer, locale string) {
	fmt.Fprint(w, renderUsage(locale))
}

// client is a thin JSON HTTP client for the /v1 API.
type client struct {
	cfg Config
	hc  *http.Client
}

const (
	maxBufferedResponseBody      = httpbody.MaxClientResponseBodyBytes
	maxBufferedErrorResponseBody = httpbody.MaxClientErrorResponseBodyBytes
)

// Request budgets (WEB-04). Ordinary calls answer well inside the default.
// The server runs a few routes longer and lifts its own write deadline for
// them; the CLI gives each the same budget, so it neither abandons work the
// server is still doing (a verified erasure, a siloed provisioning, a path
// discovery, a remote-model answer) nor cuts an export download short.
var defaultRequestTimeout = 15 * time.Second

// downloadTimeout is the server's export budget, given to every download.
const downloadTimeout = 15 * time.Minute

// longRequests are the routes the server runs past the default, with the
// budget it gives each.
var longRequests = []struct {
	method, template string
	budget           time.Duration
}{
	{http.MethodPost, "/v1/lifecycle/erase", 15 * time.Minute},
	{http.MethodPost, "/v1/lifecycle/subjects/erase", 15 * time.Minute},
	{http.MethodPost, "/provider/v1/tenants/{id}/erase", 15 * time.Minute},
	{http.MethodPost, "/provider/v1/tenants", 5 * time.Minute},
	{http.MethodPost, "/v1/tests/{id}/path", 150 * time.Second},
	{http.MethodPost, "/v1/ai/ask", 15 * time.Minute}, // the server ends it when its model has had its time
	// Complete counter history uses the server's one-minute default plus transport margin.
	{http.MethodPost, "/v1/flows/capacity/agreements/{id}/check", 75 * time.Second},
	{http.MethodPost, "/v1/flows/capacity/forecast", 75 * time.Second},
	{http.MethodPost, "/v1/incidents/{id}/impact", 75 * time.Second},
	{http.MethodPost, "/v1/incidents/{id}/verdict", 75 * time.Second},
	{http.MethodPost, "/v1/incidents/{id}/exports", 75 * time.Second},
	{http.MethodPost, "/v1/incidents/{id}/drafts", 5*time.Minute + 15*time.Second},
	{http.MethodGet, "/v1/changes/{id}/effects", 75 * time.Second},
	{http.MethodPost, "/v1/dashboard-reports", 5*time.Minute + 15*time.Second},
}

// requestBudget is the time a request may take: the server's budget for a
// long-running route, the default for any other.
func requestBudget(method, path string) time.Duration {
	path = requestPath(path)
	for _, r := range longRequests {
		if r.method == method && pathMatchesTemplate(r.template, path) {
			return r.budget
		}
	}
	return defaultRequestTimeout
}

// pathMatchesTemplate matches a request path against a route template whose
// {param} segments match any one non-empty segment.
func pathMatchesTemplate(template, path string) bool {
	want, got := strings.Split(template, "/"), strings.Split(path, "/")
	if len(want) != len(got) {
		return false
	}
	for i := range want {
		if strings.HasPrefix(want[i], "{") {
			if got[i] == "" {
				return false
			}
			continue
		}
		if want[i] != got[i] {
			return false
		}
	}
	return true
}

func newClient(cfg Config) *client {
	return &client{cfg: cfg, hc: &http.Client{Timeout: defaultRequestTimeout, Transport: clientTransport(cfg)}}
}

// clientTransport verifies the control plane against the OS trust store, or
// against the operator's private CA bundle when PROBECTL_CA_FILE / --ca-file
// is set (DPR-077). Verification is never disabled; an unreadable or
// non-PEM bundle fails at the first request with the reason, not silently.
func clientTransport(cfg Config) http.RoundTripper {
	if cfg.CAFile == "" {
		return &http.Transport{TLSClientConfig: crypto.HardenedClientTLSConfig(), Proxy: http.ProxyFromEnvironment}
	}
	tlsCfg, err := crypto.HardenedClientTLSConfigWithCAFile(cfg.CAFile)
	if err != nil {
		return failingTransport{err: fmt.Errorf("cli: PROBECTL_CA_FILE: %w", err)}
	}
	return &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment}
}

type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// composeAPIURL preserves the CLI's established base-path prefix behavior but
// proves string concatenation cannot change the configured origin. Without
// this check a target beginning with "@other-host" could reinterpret the
// configured host as URL userinfo and receive tenant/auth headers.
func composeAPIURL(baseRaw, requestTarget string) (*url.URL, error) {
	base, err := url.Parse(strings.TrimSpace(baseRaw))
	if err != nil || base.Scheme == "" || base.Host == "" || base.Opaque != "" {
		return nil, errors.New("CLI API base URL must be an absolute http(s) origin")
	}
	if base.Scheme != "http" && base.Scheme != "https" {
		return nil, errors.New("CLI API base URL must use http or https")
	}
	if base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("CLI API base URL must not contain credentials, a query, or a fragment")
	}
	target, err := url.Parse(base.String() + requestTarget)
	if err != nil || target.Scheme == "" || target.Host == "" || target.Opaque != "" || target.User != nil || target.Fragment != "" {
		return nil, errors.New("CLI API request target is malformed or changes authority")
	}
	if !sameAPIOrigin(base, target) {
		return nil, errors.New("CLI API request target must remain on the configured origin")
	}
	return target, nil
}

func resolveAPIURL(baseRaw, requestTarget string) (*url.URL, error) {
	target, err := composeAPIURL(baseRaw, requestTarget)
	if err != nil {
		return nil, err
	}
	if target.Scheme != "https" && !apiLoopbackHost(target.Hostname()) {
		return nil, errors.New("CLI API requests require HTTPS (plaintext HTTP is limited to loopback development)")
	}
	return target, nil
}

func apiLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "localhost" {
		return true
	}
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && address.Unmap().IsLoopback()
}

func sameAPIOrigin(left, right *url.URL) bool {
	if left == nil || right == nil || !strings.EqualFold(left.Scheme, right.Scheme) ||
		!strings.EqualFold(left.Hostname(), right.Hostname()) {
		return false
	}
	effectivePort := func(target *url.URL) string {
		if port := target.Port(); port != "" {
			return port
		}
		if strings.EqualFold(target.Scheme, "https") {
			return "443"
		}
		return "80"
	}
	return effectivePort(left) == effectivePort(right)
}

func (c *client) requestHTTPClient(initial *url.URL, sensitive bool) *http.Client {
	base := c.hc
	if base == nil {
		base = &http.Client{Timeout: defaultRequestTimeout}
	}
	clone := *base
	previous := clone.CheckRedirect
	clone.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		// Passwords, enrollment tokens, and TOTP values are valid only for the
		// exact endpoint selected by the operator. Never replay that body, even
		// to another path on the same control-plane origin.
		if sensitive {
			return http.ErrUseLastResponse
		}
		// All other authenticated requests may follow same-origin redirects,
		// but tenant/auth headers and request bodies never cross an origin or a
		// TLS downgrade boundary.
		if !sameAPIOrigin(initial, next.URL) {
			return http.ErrUseLastResponse
		}
		if previous != nil {
			return previous(next, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &clone
}

func (c *client) setRequestIdentity(req *http.Request) {
	if c.cfg.SessionCookie != "" {
		req.AddCookie(&http.Cookie{
			Name:  auth.SessionCookie,
			Value: c.cfg.SessionCookie,
		})
	} else if c.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}
	if c.cfg.Tenant != "" {
		req.Header.Set("X-Probectl-Tenant", c.cfg.Tenant)
	}
}

// do performs a request and returns the decoded body or a domain error message.
func (c *client) do(method, path string, body any, out any) error {
	return c.doVersioned(method, path, body, out, nil)
}

type brandRevision struct {
	ifMatch string
	etag    string
}

func (c *client) doVersioned(method, path string, body any, out any, revision *brandRevision) error {
	policy, err := c.cfg.httpPolicy()
	if err != nil {
		return err
	}
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	target, err := resolveAPIURL(c.cfg.BaseURL, path)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(method, target.String(), r)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if revision != nil && revision.ifMatch != "" {
		req.Header.Set("If-Match", revision.ifMatch)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c.setRequestIdentity(req)

	_, sensitiveTarget := sensitiveProviderOperationURL(method, target)
	_, sensitivePath := sensitiveProviderOperationPath(method, path)
	sensitive := sensitiveTarget || sensitivePath
	hc := c.requestHTTPClient(target, sensitive)
	hc.Timeout = policy.requestBudget(method, path)
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	data, err := readBufferedResponse(resp, policy.responseBytes)
	if err != nil {
		return err
	}

	if resp.StatusCode/100 != 2 {
		if ok, err := formatAPIError(data, c.cfg.Locale); ok {
			if hasUnverifiedEraseReport(method, path, data) {
				return &unverifiedEraseReportError{cause: err, body: append([]byte(nil), data...)}
			}
			return err
		}
		return statusError(resp.StatusCode, path)
	}
	signedDownload := isSignedDownloadRoute(method, path)
	if signedDownload {
		if !isDownload(resp) || len(data) == 0 {
			return errors.New("the signed export is missing its attachment body; refused")
		}
		if err := verifySignedDownload(method, path, resp.Header, data, c.cfg.ExpectedUsageFingerprint); err != nil {
			return err
		}
	}
	if revision != nil {
		revision.etag = resp.Header.Get("ETag")
	}
	if out != nil && (len(data) > 0 || isYAMLResponse(resp)) {
		if signedDownload || isDownload(resp) || isYAMLResponse(resp) {
			// A download (a CSV or JSON Lines billing export, for one) goes
			// out exactly as served, once its signature verifies.
			if raw, ok := out.(*any); ok {
				*raw = rawBody(data)
				return nil
			}
		}
		return json.Unmarshal(data, out)
	}
	return nil
}

// rawBody is a non-JSON response printed exactly as served.
type rawBody []byte

// isYAMLResponse recognizes structured YAML exports even when the server does
// not label them as attachments. Keep unknown media types on the JSON path.
func isYAMLResponse(resp *http.Response) bool {
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return err == nil && (mediaType == "application/yaml" || mediaType == "text/yaml" || mediaType == "application/x-yaml")
}

// isDownload reports whether a response is a file the server hands over
// (Content-Disposition: attachment) rather than a JSON answer.
func isDownload(resp *http.Response) bool {
	disposition, _, err := mime.ParseMediaType(resp.Header.Get("Content-Disposition"))
	return err == nil && disposition == "attachment"
}

// signedDownloads are the routes whose answer the server always signs: the
// MSP usage export carries a detached Ed25519 signature over its exact bytes
// (docs/metering.md).
var signedDownloads = []string{"/provider/v1/usage/export"}

// isSignedDownloadRoute covers the usage export even when a compromised peer
// omits or changes Content-Disposition. The route, not that response header,
// decides whether signature verification is mandatory.
func isSignedDownloadRoute(method, path string) bool {
	if method != http.MethodGet {
		return false
	}
	u, err := url.Parse(path)
	if err != nil {
		return false
	}
	for _, route := range signedDownloads {
		if u.Path == route {
			return true
		}
	}
	return false
}

func validUsageFingerprint(value string) bool {
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	bytes, err := hex.DecodeString(value[len("sha256:"):])
	return err == nil && hex.EncodeToString(bytes) == value[len("sha256:"):]
}

// verifySignedDownload checks the exact bytes and, when configured, requires
// the signer key fingerprint the operator obtained through another channel.
func verifySignedDownload(method, path string, h http.Header, body []byte, expectedFingerprint string) error {
	if !isSignedDownloadRoute(method, path) {
		return nil
	}
	if alg := h.Get("X-Probectl-Usage-Signature-Alg"); alg != "ed25519" {
		return fmt.Errorf("the export is not signed with ed25519 (signature algorithm %q); refused", alg)
	}
	key, keyErr := base64.StdEncoding.DecodeString(h.Get("X-Probectl-Usage-Signing-Key"))
	sig, sigErr := base64.StdEncoding.DecodeString(h.Get("X-Probectl-Usage-Signature"))
	if keyErr != nil || sigErr != nil || len(key) == 0 || len(sig) == 0 {
		return errors.New("the export's signature or signing key is missing or malformed; refused")
	}
	fingerprint := "sha256:" + hex.EncodeToString(crypto.Hash(key))
	if h.Get("X-Probectl-Usage-Signing-Key-Fingerprint") != fingerprint {
		return errors.New("the export's signing key does not match its fingerprint; refused")
	}
	if expectedFingerprint != "" && expectedFingerprint != fingerprint {
		return errors.New("the export's signer does not match the expected fingerprint; refused")
	}
	if ok, err := crypto.VerifyEd25519(key, body, sig); err != nil || !ok {
		return errors.New("the export's signature does not verify over its bytes; refused")
	}
	return nil
}

// requestPath is a request target without its query string.
func requestPath(path string) string {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		return path[:i]
	}
	return path
}

func (c *client) stream(method, path string, body any, w io.Writer) error {
	policy, err := c.cfg.httpPolicy()
	if err != nil {
		return err
	}
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	target, err := resolveAPIURL(c.cfg.BaseURL, path)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(method, target.String(), r)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/gzip")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.cfg.SessionCookie != "" {
		req.AddCookie(&http.Cookie{
			Name:  auth.SessionCookie,
			Value: c.cfg.SessionCookie,
		})
	} else if c.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}
	if c.cfg.Tenant != "" {
		req.Header.Set("X-Probectl-Tenant", c.cfg.Tenant)
	}
	_, sensitiveTarget := sensitiveProviderOperationURL(method, target)
	_, sensitivePath := sensitiveProviderOperationPath(method, path)
	sensitive := sensitiveTarget || sensitivePath
	hc := c.requestHTTPClient(target, sensitive)
	hc.Timeout = policy.downloadTimeout
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		data, err := readBufferedResponse(resp, policy.responseBytes)
		if err != nil {
			return err
		}
		if ok, err := formatAPIError(data, c.cfg.Locale); ok {
			return err
		}
		return statusError(resp.StatusCode, path)
	}
	_, err = io.Copy(w, resp.Body)
	return err
}

func readBufferedResponse(resp *http.Response, limit int64) ([]byte, error) {
	if resp.StatusCode/100 != 2 {
		limit = maxBufferedErrorResponseBody
	}
	data, err := httpbody.ReadLimited(resp.Body, limit)
	if err != nil {
		return nil, fmt.Errorf("read API response body (limit %d bytes): %w", limit, err)
	}
	return data, nil
}

// statusError explains a non-2xx answer that carried no structured API error.
// A bare 404 is how the server hides a route this deployment does not offer:
// commercial routes stay hidden until their license is installed, so say which
// license and where to check rather than printing only the status code.
func statusError(status int, path string) error {
	if status != http.StatusNotFound {
		return fmt.Errorf("unexpected status %d", status)
	}
	route := requestPath(path)
	if strings.HasPrefix(route, "/provider/") {
		return fmt.Errorf("not available on this deployment (HTTP 404 at %s): the provider API needs an MSP license; "+
			"Admin → Editions in the web UI shows what this deployment's license unlocks", route)
	}
	return fmt.Errorf("not available on this deployment (HTTP 404 at %s): the server has no such route; "+
		"a commercial feature stays hidden until its license is installed (Admin → Editions shows what is unlocked)", route)
}

func formatAPIError(data []byte, locale string) (bool, error) {
	var env struct {
		Error struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			RequestID string `json:"request_id"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &env) != nil || env.Error.Message == "" {
		return false, nil
	}
	// The server's message is English and says what to fix ("byok requires
	// byok_ref ..."); the catalog's is the code's generic label ("Validation
	// failed"). English gets the server's, as the console shows it; other
	// locales get their own language, keyed by the stable code.
	msg := env.Error.Message
	if i18n.Resolve(locale) != i18n.DefaultLocale {
		msg = i18n.ErrorMessage(locale, env.Error.Code, env.Error.Message)
	}
	if env.Error.RequestID != "" {
		return true, fmt.Errorf("%s (%s, request_id=%s)", msg, env.Error.Code, env.Error.RequestID)
	}
	return true, fmt.Errorf("%s (%s)", msg, env.Error.Code)
}

// A non-2xx erasure response can carry a report after partial deletion. The
// CLI prints this bounded, explicitly unverified envelope to stdout and still
// exits nonzero so scripts cannot mistake it for a successful attestation.
type unverifiedEraseReportError struct {
	cause error
	body  []byte
}

func (e *unverifiedEraseReportError) Error() string { return e.cause.Error() }

func hasUnverifiedEraseReport(method, path string, data []byte) bool {
	if method != http.MethodPost {
		return false
	}
	p := requestPath(path)
	if p != "/v1/lifecycle/erase" &&
		(!strings.HasPrefix(p, "/provider/v1/tenants/") || !strings.HasSuffix(p, "/erase")) {
		return false
	}
	var env struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
		Report         json.RawMessage `json:"report"`
		ReportVerified *bool           `json:"report_verified"`
	}
	if json.Unmarshal(data, &env) != nil || env.Error.Code != "erasure_report_unverified" ||
		env.ReportVerified == nil || *env.ReportVerified || len(env.Report) == 0 {
		return false
	}
	var report struct {
		TenantID     string `json:"tenant_id"`
		ReportSHA256 string `json:"report_sha256"`
	}
	return json.Unmarshal(env.Report, &report) == nil && report.TenantID != "" && report.ReportSHA256 != ""
}

func envOr(getenv func(string) string, key, def string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return def
}

// extractBoolFlag removes every occurrence of name from args, reporting presence.
func extractBoolFlag(args []string, name string) ([]string, bool) {
	out := args[:0:0]
	found := false
	for _, a := range args {
		if a == name {
			found = true
			continue
		}
		out = append(out, a)
	}
	return out, found
}
