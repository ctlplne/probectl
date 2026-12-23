// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package testsupport

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// RenderSpec is one page of a live control plane to render in a real
// Chromium as a signed-in user (scripts/realstack_render.mjs).
type RenderSpec struct {
	URL      string          `json:"url"`
	Cookies  []RenderCookie  `json:"cookies"`
	Expect   []string        `json:"expect"`
	Absent   []string        `json:"absent"`
	Steps    []RenderStep    `json:"steps,omitempty"`
	Controls []RenderControl `json:"controls,omitempty"`
	// Theme uses the shipped toggle and verifies both theme selectors. Empty
	// preserves the existing render. Accessibility requests a real axe run on
	// the final served page; a missing/unexecuted report never qualifies.
	Theme         string `json:"theme,omitempty"`
	Accessibility bool   `json:"accessibility,omitempty"`
	// ScreenshotName saves the final page as <name>.png in
	// PROBECTL_RENDER_SCREENSHOT_DIR when that is set (a local receipt; CI
	// leaves it unset and nothing is written).
	ScreenshotName string `json:"-"`
	Screenshot     string `json:"screenshot,omitempty"`
	// ScreenshotAt, a CSS selector matching one element, scrolls that element
	// to the top of its scrolling pane and captures the viewport instead of
	// the whole page from the top: the console scrolls inside its own pane,
	// so a full-page capture never shows what sits below the fold.
	ScreenshotAt string `json:"screenshotAt,omitempty"`
	// TrustCertFiles are the PEM leaf certificates of HTTPS servers under a
	// throwaway test CA (an HTTPS control plane, an IdP). The browser trusts
	// their public keys outright, so every handshake verifies on the first
	// attempt. It never changes what the control plane itself verifies.
	TrustCertFiles []string `json:"trustCertFiles,omitempty"`
	// CAFile verifies an HTTPS control plane for the placeholder check.
	CAFile    string `json:"-"`
	TimeoutMs int    `json:"timeoutMs"`
	// RetrySafe declares that re-running the whole render from a fresh
	// browser cannot act twice (a sign-in: the IdP accepts a second login), so
	// a network-change abort may retry a render WITH Steps too. Never set it
	// on steps that change server state.
	RetrySafe bool `json:"-"`
}

// RenderControl must be visible by role and exact accessible name once the
// steps have run. Within restricts its scope. Count checks the complete DOM
// population when the bounded body text is insufficient.
type RenderControl struct {
	Role   string `json:"role"`
	Name   string `json:"name,omitempty"`
	Within string `json:"within,omitempty"`
	Count  int    `json:"count,omitempty"`
}

// RenderStep clicks the one control with Role (default "button") and the exact
// accessible name Click, then waits for every Expect text and, when Gone is
// set, for that control to leave the page (the UI re-rendered from the
// server's answer); Vanish waits the same way for another control of that role
// (the row action a confirm dialog completes). An ambiguous or missing control
// fails the render instead of clicking a guess. A Fill step instead types
// Value into the one element the CSS selector Fill matches (a third-party
// form, such as an IdP login page), and a Select step chooses the option
// whose value is Value in the one <select> the CSS selector Select matches. An
// Upload step gives the one file input that selector matches the file at Value.
// A click step with Download set expects the click to start a download (a
// link with the download attribute) and saves the file at that path; Within
// looks for the control only inside the one element that CSS selector matches
// (a dialog whose button shares the name of the control that opened it).
// Summary selects a native <summary> by exact text instead of an ARIA role;
// Playwright does not assign that element an implicit button role.
type RenderStep struct {
	Click   string   `json:"click,omitempty"`
	Role    string   `json:"role,omitempty"`
	Summary bool     `json:"summary,omitempty"`
	Within  string   `json:"within,omitempty"`
	Expect  []string `json:"expect,omitempty"`
	// ExpectWithin scopes this step's expected/absent text only. Within
	// continues to scope the click, whose toast may be outside that element.
	ExpectWithin string   `json:"expectWithin,omitempty"`
	Absent       []string `json:"absent,omitempty"`
	Gone         bool     `json:"gone,omitempty"`
	Vanish       string   `json:"vanish,omitempty"`
	Fill         string   `json:"fill,omitempty"`
	Select       string   `json:"select,omitempty"`
	Upload       string   `json:"upload,omitempty"`
	Value        string   `json:"value,omitempty"`
	Download     string   `json:"download,omitempty"`
}

// RenderCookie is a cookie set on the page's origin before it loads, or one
// the browser held when the render ended (RenderResult.Cookies).
type RenderCookie struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Domain string `json:"domain,omitempty"`
	Path   string `json:"path,omitempty"`
}

// RenderResult is what the browser saw: expected text that never rendered,
// forbidden text that did, the page's rendered body text, and the cookies the
// browser held at the end (a session minted by a real login, for instance).
type RenderResult struct {
	Missing       []string             `json:"missing"`
	Present       []string             `json:"present"`
	Title         string               `json:"title"`
	URL           string               `json:"url"`
	Errors        []string             `json:"errors"`
	Text          string               `json:"text"`
	Cookies       []RenderCookie       `json:"cookies"`
	Theme         string               `json:"theme,omitempty"`
	Accessibility *RenderAccessibility `json:"accessibility,omitempty"`
}

type RenderAccessibility struct {
	Executed   bool                      `json:"executed"`
	Passes     int                       `json:"passes"`
	Incomplete int                       `json:"incomplete"`
	Violations []RenderAccessibilityRule `json:"violations"`
}

type RenderAccessibilityRule struct {
	ID       string                     `json:"id"`
	Impact   string                     `json:"impact"`
	Targets  [][]string                 `json:"targets"`
	Contrast []RenderContrastDiagnostic `json:"contrast,omitempty"`
}

type RenderContrastDiagnostic struct {
	Foreground string   `json:"foreground"`
	Background string   `json:"background"`
	Ratio      float64  `json:"ratio"`
	Expected   string   `json:"expected"`
	Opacities  []string `json:"opacities"`
}

// Cookie returns the value of the named cookie the browser held at the end.
func (r RenderResult) Cookie(name string) string {
	for _, c := range r.Cookies {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// placeholderMarker identifies the ARCH-004 placeholder index.html the control
// plane embeds when the web bundle was not built into internal/webui/dist.
const placeholderMarker = "ARCH-004 placeholder"

// RenderUI renders spec.URL in a real Chromium against the live server and
// fails the test unless every Expect text renders and no Absent text does.
// It needs the real web bundle embedded in the control plane (CI overlays
// web/dist onto internal/webui/dist before the integration build, as the
// release image does), node, and the browser-worker's pinned Playwright with a
// Chromium; a missing piece is SkipOrFatal, so the integration lane fails
// rather than silently skipping a rendered-UI receipt.
func RenderUI(t testing.TB, spec RenderSpec) RenderResult {
	t.Helper()
	if spec.Theme != "" && spec.Theme != "light" && spec.Theme != "dark" {
		t.Fatal("unknown served render theme", spec.Theme)
	}
	if embedsPlaceholderUI(t, spec.URL, spec.CAFile) {
		SkipOrFatal(t, "the control plane embeds the placeholder UI: build web/ and overlay web/dist onto internal/webui/dist before compiling (CI does this; locally: npm --prefix web run build && cp -R web/dist/. internal/webui/dist/)")
	}
	if spec.TimeoutMs == 0 {
		spec.TimeoutMs = 30000
	}
	res := renderOnce(t, spec)
	// A CI runner that creates or attaches a Docker network mid-render makes
	// Chromium abort the page's requests with net::ERR_NETWORK_CHANGED, and the
	// SPA then shows its unavailable screen (CI run 40098433056, F18). That is a
	// transport abort, not an application result, so a read-only render (no
	// Steps, which could act twice) or a RetrySafe one (a sign-in, CI run
	// 40111139005, F40) is retried once from a fresh browser. The retry's own
	// result is judged exactly like the first.
	if shouldRetryRender(spec, res) {
		t.Logf("render %s: Chromium reported net::ERR_NETWORK_CHANGED; retrying the render once", spec.URL)
		res = renderOnce(t, spec)
	}
	if spec.Theme != "" && res.Theme != spec.Theme {
		t.Fatal("served theme proof did not execute the requested theme", spec.Theme, res.Theme)
	}
	if spec.Accessibility {
		proof := res.Accessibility
		if proof == nil || !proof.Executed || proof.Passes == 0 {
			t.Fatalf("served accessibility proof was missing or unexecuted: proof=%+v missing=%q forbidden=%q page_errors=%q title=%q url=%q",
				proof, res.Missing, res.Present, res.Errors, res.Title, res.URL)
		}
		if len(proof.Violations) != 0 {
			t.Fatalf("served accessibility violations: %+v", proof.Violations)
		}
		t.Logf("served Chromium accessibility: theme=%s passes=%d incomplete=%d violations=0", res.Theme, proof.Passes, proof.Incomplete)
	}
	if failedRender(res) {
		t.Fatalf("rendered %s (%q): missing %q, must-not-render %q present, page errors %q\nrendered text:\n%s",
			spec.URL, res.Title, res.Missing, res.Present, res.Errors, res.Text)
	}
	return res
}

func failedRender(res RenderResult) bool { return len(res.Missing) > 0 || len(res.Present) > 0 }

// shouldRetryRender: only a render that is MISSING expected text, shows
// nothing it must not (a must-not-render hit, e.g. another tenant's data, is
// never retried away), cannot act twice (no Steps, or RetrySafe), and whose
// page errors include a Chromium network-change abort.
func shouldRetryRender(spec RenderSpec, res RenderResult) bool {
	return len(res.Missing) > 0 && len(res.Present) == 0 && (len(spec.Steps) == 0 || spec.RetrySafe) && networkChanged(res.Errors)
}

func networkChanged(errs []string) bool {
	for _, e := range errs {
		if strings.Contains(e, "net::ERR_NETWORK_CHANGED") {
			return true
		}
	}
	return false
}

// renderOnce runs one Chromium render of spec and decodes its result.
func renderOnce(t testing.TB, spec RenderSpec) RenderResult {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		SkipOrFatal(t, "node is unavailable for the rendered-UI receipt: %v", err)
	}
	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	if dir := os.Getenv("PROBECTL_RENDER_SCREENSHOT_DIR"); dir != "" && spec.ScreenshotName != "" {
		spec.Screenshot = filepath.Join(dir, filepath.Base(spec.ScreenshotName)+".png")
	}
	in, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(spec.TimeoutMs)*time.Millisecond+90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, filepath.Join(root, "scripts", "realstack_render.mjs"))
	cmd.Stdin = bytes.NewReader(in)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := stderr.String()
		if strings.Contains(msg, "Executable doesn't exist") || strings.Contains(msg, "is not installed") || strings.Contains(msg, "Cannot find module") {
			SkipOrFatal(t, "no Chromium for the rendered-UI receipt (CI: npx playwright install --with-deps chromium in browser-worker; locally set PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH): %s", msg)
		}
		t.Fatalf("render %s: %v\n%s", spec.URL, err, msg)
	}
	var res RenderResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("decode render result: %v\n%s", err, stdout.String())
	}
	return res
}

// embedsPlaceholderUI reports whether the control plane serving pageURL embeds
// the placeholder instead of the real single-page app (it reads the origin's
// /ui/, so a render that starts at a login redirect is checked too).
func embedsPlaceholderUI(t testing.TB, pageURL, caFile string) bool {
	t.Helper()
	page, err := url.Parse(pageURL)
	if err != nil {
		t.Fatalf("render url %s: %v", pageURL, err)
	}
	ui := page.Scheme + "://" + page.Host + "/ui/"
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ui, nil)
	if err != nil {
		t.Fatalf("render url %s: %v", ui, err)
	}
	client, err := crypto.HardenedHTTPClientWithCAFile(30*time.Second, caFile)
	if err != nil {
		t.Fatalf("render CA file: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("fetch %s: %v", ui, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return strings.Contains(string(body), placeholderMarker)
}

// repoRoot is the module root (the directory holding go.mod).
func repoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", os.ErrNotExist
		}
		dir = parent
	}
}

// DatetimeLocalUTC is the value a browser holds in a datetime-local input for t
// in UTC, the console's zone when no time zone is set. Chromium serializes the
// shortest form, and Playwright's fill must match it.
func DatetimeLocalUTC(t time.Time) string {
	t = t.UTC().Truncate(time.Millisecond)
	switch {
	case t.Nanosecond() != 0:
		return t.Format("2006-01-02T15:04:05.000")
	case t.Second() != 0:
		return t.Format("2006-01-02T15:04:05")
	default:
		return t.Format("2006-01-02T15:04")
	}
}
