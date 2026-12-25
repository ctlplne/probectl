// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package docs

// The docs standard (docs/style-guide.md), enforced. Every page under docs/
// plus the repository README is in exactly one place: the sidebar
// (nav.json), the explicit unlisted list, or the redirect stubs that keep a
// moved page's old address working. Every local link and #anchor resolves.
// Every docs/ page that is not frozen opens with the opening card; README has
// a shorter entry path. Each page links each
// glossary term on first use and avoids the words the style guide bans.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

const manifestSchema = "probectl.io/docs-manifest/v1"

type docsManifest struct {
	Schema   string `json:"schema"`
	Unlisted []struct {
		Path   string `json:"path"`
		Reason string `json:"reason"`
	} `json:"unlisted"`
	Frozen []struct {
		Path   string `json:"path"`
		Reason string `json:"reason"`
	} `json:"frozen"`
	Redirects []struct {
		From string `json:"from"`
		To   string `json:"to"`
	} `json:"redirects"`
	PendingRewrite []string `json:"pending_rewrite"`
}

// docPage is one page, keyed by its path relative to the repository root
// ("docs/install.md", "README.md").
type docPage struct {
	rel  string
	body string
}

func loadManifest(t *testing.T) docsManifest {
	t.Helper()
	raw, err := os.ReadFile("docs-manifest.json")
	if err != nil {
		t.Fatalf("read docs-manifest.json: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m docsManifest
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("docs-manifest.json does not parse: %v", err)
	}
	if m.Schema != manifestSchema {
		t.Fatalf("docs-manifest.json schema = %q, want %q", m.Schema, manifestSchema)
	}
	return m
}

func loadPages(t *testing.T) map[string]docPage {
	t.Helper()
	pages := map[string]docPage{}
	err := filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".md") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel := "docs/" + filepath.ToSlash(p)
		pages[rel] = docPage{rel: rel, body: string(b)}
		return nil
	})
	if err != nil {
		t.Fatalf("walk docs: %v", err)
	}
	b, err := os.ReadFile(filepath.Join("..", "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	pages["README.md"] = docPage{rel: "README.md", body: string(b)}
	return pages
}

func routeToRel(route string) string {
	if route == "readme" {
		return "README.md"
	}
	return "docs/" + route + ".md"
}

func navRels(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile("nav.json")
	if err != nil {
		t.Fatalf("read nav.json: %v", err)
	}
	var nav navFile
	if err := json.Unmarshal(raw, &nav); err != nil {
		t.Fatalf("nav.json: %v", err)
	}
	out := map[string]bool{}
	for _, s := range nav.Sections {
		for _, it := range s.Items {
			out[routeToRel(it.Route)] = true
		}
	}
	return out
}

// TestDocsEveryPageHasAPlace: a page nobody can reach from the sidebar must be
// listed on purpose, with the reason; a stub must be a declared redirect.
func TestDocsEveryPageHasAPlace(t *testing.T) {
	m := loadManifest(t)
	pages := loadPages(t)
	nav := navRels(t)
	place := map[string]string{}
	claim := func(rel, where string) {
		if prev, ok := place[rel]; ok {
			t.Errorf("%s is in both %s and %s", rel, prev, where)
		}
		place[rel] = where
	}
	for rel := range nav {
		claim(rel, "nav.json")
	}
	for _, u := range m.Unlisted {
		if strings.TrimSpace(u.Reason) == "" {
			t.Errorf("unlisted %s has no reason", u.Path)
		}
		claim(u.Path, "unlisted")
	}
	for _, r := range m.Redirects {
		claim(routeToRel(r.From), "redirects")
	}
	var missing []string
	for rel := range pages {
		if _, ok := place[rel]; !ok {
			missing = append(missing, rel)
		}
	}
	sort.Strings(missing)
	for _, rel := range missing {
		t.Errorf("%s is in neither nav.json, the unlisted list nor the redirects: add it to one", rel)
	}
	for rel, where := range place {
		if _, ok := pages[rel]; !ok {
			t.Errorf("%s lists %s, which does not exist", where, rel)
		}
	}
}

var mdLink = regexp.MustCompile(`\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)`)

// TestDocsMovedRoutesKeepAStub: the site has no redirect table, so an old
// address keeps working only while its stub exists and points at the new page.
func TestDocsMovedRoutesKeepAStub(t *testing.T) {
	m := loadManifest(t)
	pages := loadPages(t)
	from := map[string]bool{}
	for _, r := range m.Redirects {
		from[r.From] = true
	}
	for _, r := range m.Redirects {
		if msg := navItemProblem(navItem{Route: r.From, Label: "x"}); msg != "" {
			t.Errorf("redirect from %q: %s", r.From, msg)
			continue
		}
		if msg := navItemProblem(navItem{Route: r.To, Label: "x"}); msg != "" {
			t.Errorf("redirect %q -> %q: target %s", r.From, r.To, msg)
			continue
		}
		if from[r.To] {
			t.Errorf("redirect %q -> %q points at another stub: chains are not allowed", r.From, r.To)
		}
		stub := pages[routeToRel(r.From)]
		dir := filepath.Dir(routeToRel(r.From))
		ok := false
		for _, l := range mdLink.FindAllStringSubmatch(stub.body, -1) {
			target := strings.SplitN(l[2], "#", 2)[0]
			if filepath.ToSlash(filepath.Clean(filepath.Join(dir, target))) == routeToRel(r.To) {
				ok = true
			}
		}
		if !ok {
			t.Errorf("stub %s does not link to %s", routeToRel(r.From), routeToRel(r.To))
		}
		if n := strings.Count(strings.TrimSpace(stub.body), "\n"); n+1 > 12 {
			t.Errorf("stub %s has %d lines: a stub only points to the new page", routeToRel(r.From), n+1)
		}
	}
}

// slug is the GitHub heading id (github-slugger), which the docs site
// (marked-gfm-heading-id) and GitHub both generate.
func slug(heading string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(heading) {
		switch {
		case r == ' ':
			b.WriteRune('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsMark(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

var (
	fence       = regexp.MustCompile("^\\s*(```|~~~)")
	headingLine = regexp.MustCompile(`^(#{1,6})\s+(.*?)\s*#*\s*$`)
	inlineCode  = regexp.MustCompile("`[^`]*`")
	htmlComment = regexp.MustCompile(`<!--.*?-->`)
	htmlAnchor  = regexp.MustCompile(`<a\s+(?:name|id)="([^"]+)"`)
)

// headingText strips the inline markdown a heading may carry, as the slugger
// sees rendered text.
func headingText(h string) string {
	h = mdLink.ReplaceAllString(h, "$1")
	h = strings.NewReplacer("`", "", "*", "", "<", "", ">", "").Replace(h)
	return h
}

func anchorsOf(body string) map[string]bool {
	out := map[string]bool{}
	seen := map[string]int{}
	inFence := false
	for _, line := range strings.Split(body, "\n") {
		if fence.MatchString(line) {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		for _, a := range htmlAnchor.FindAllStringSubmatch(line, -1) {
			out[a[1]] = true
		}
		h := headingLine.FindStringSubmatch(line)
		if h == nil {
			continue
		}
		s := slug(headingText(h[2]))
		if n := seen[s]; n > 0 {
			out[s+"-"+strconv.Itoa(n)] = true
		} else {
			out[s] = true
		}
		seen[s]++
	}
	return out
}

// proseLines yields the lines a reader reads as text: no fenced code, no
// HTML comments, with the line number.
func proseLines(body string, fn func(n int, line string)) {
	inFence := false
	for i, line := range strings.Split(body, "\n") {
		if fence.MatchString(line) {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		fn(i+1, htmlComment.ReplaceAllString(line, ""))
	}
}

// TestDocsLocalLinksResolve: every relative link points at a file in the
// repository, and every #anchor into a markdown page names a real heading.
func TestDocsLocalLinksResolve(t *testing.T) {
	pages := loadPages(t)
	anchors := map[string]map[string]bool{}
	for rel, p := range pages {
		anchors[rel] = anchorsOf(p.body)
	}
	for rel, p := range pages {
		dir := filepath.Dir(rel)
		proseLines(p.body, func(n int, line string) {
			line = inlineCode.ReplaceAllString(line, "")
			for _, l := range mdLink.FindAllStringSubmatch(line, -1) {
				target := strings.Trim(l[2], "<>")
				if target == "" || regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:`).MatchString(target) || strings.HasPrefix(target, "/") {
					continue
				}
				path, frag, _ := strings.Cut(target, "#")
				dest := rel
				if path != "" {
					dest = filepath.ToSlash(filepath.Clean(filepath.Join(dir, path)))
					if strings.HasPrefix(dest, "..") {
						t.Errorf("%s:%d: %s leaves the repository", rel, n, target)
						continue
					}
					if _, err := os.Stat(filepath.Join("..", dest)); err != nil {
						t.Errorf("%s:%d: %s: no such file", rel, n, target)
						continue
					}
				}
				if frag == "" || !strings.HasSuffix(dest, ".md") {
					continue
				}
				a, ok := anchors[dest]
				if !ok {
					b, err := os.ReadFile(filepath.Join("..", dest))
					if err != nil {
						continue
					}
					a = anchorsOf(string(b))
					anchors[dest] = a
				}
				if !a[strings.ToLower(frag)] {
					t.Errorf("%s:%d: %s: %s has no heading #%s", rel, n, target, dest, frag)
				}
			}
		})
	}
}

var (
	repoDocRef = regexp.MustCompile(`docs/[A-Za-z0-9_./-]+\.md(?:#[A-Za-z0-9_-]+)?`)
	slugShaped = regexp.MustCompile(`^[a-z0-9_-]+$`)
)

// TestDocsReferencesFromCodeResolve: code comments, the capability catalog,
// the product contract, the claims files and the web UI name docs pages (and
// sometimes a #section). A page move or a heading rewrite must update them.
func TestDocsReferencesFromCodeResolve(t *testing.T) {
	anchors := map[string]map[string]bool{}
	skipDir := map[string]bool{".git": true, "node_modules": true, "gen": true, "dist": true, "vendor": true, "testdata": true, "scripts": true}
	exts := map[string]bool{".go": true, ".ts": true, ".tsx": true, ".json": true, ".yaml": true, ".yml": true}
	root := ".."
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDir[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		// Tests and gate scripts plant missing pages on purpose (selftests,
		// fixtures); the references a reader follows live in product code,
		// charts, the capability catalog, the contract and the web UI.
		if !exts[filepath.Ext(p)] || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		for _, ref := range repoDocRef.FindAllString(string(b), -1) {
			path, frag, _ := strings.Cut(ref, "#")
			if strings.Contains(path, "*") || strings.Contains(path, "<") {
				continue
			}
			body, err := os.ReadFile(filepath.Join(root, path))
			if err != nil {
				t.Errorf("%s names %s, which does not exist", rel, path)
				continue
			}
			// capabilities.yaml fragments are literal-text needles
			// ("file:docs/x.md#Heading text"), which the completeness gate checks.
			if frag == "" || !slugShaped.MatchString(frag) || rel == "capabilities.yaml" {
				continue
			}
			a, ok := anchors[path]
			if !ok {
				a = anchorsOf(string(body))
				anchors[path] = a
			}
			if !a[strings.ToLower(frag)] {
				t.Errorf("%s names %s#%s, which has no such heading", rel, path, frag)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repository: %v", err)
	}
}

// standardPages are the pages the writing rules apply to: not frozen, not a
// stub, not waiting for their rewrite.
func standardPages(t *testing.T) map[string]docPage {
	t.Helper()
	m := loadManifest(t)
	pages := loadPages(t)
	skip := map[string]bool{}
	for _, f := range m.Frozen {
		if strings.TrimSpace(f.Reason) == "" {
			t.Errorf("frozen %s has no reason", f.Path)
		}
		skip[f.Path] = true
	}
	for _, r := range m.Redirects {
		skip[routeToRel(r.From)] = true
	}
	for _, p := range m.PendingRewrite {
		if _, ok := pages[p]; !ok {
			t.Errorf("pending_rewrite lists %s, which does not exist", p)
		}
		skip[p] = true
	}
	// DOCS_STANDARD_EXTRA (comma-separated repo paths) checks pages still
	// listed in pending_rewrite as if they were done, so a rewrite can be
	// tested before it leaves the list.
	for _, p := range strings.Split(os.Getenv("DOCS_STANDARD_EXTRA"), ",") {
		if p = strings.TrimSpace(p); p != "" {
			delete(skip, p)
		}
	}
	out := map[string]docPage{}
	for rel, p := range pages {
		if !skip[rel] {
			out[rel] = p
		}
	}
	return out
}

var cardLabels = []string{"Kind", "What it is", "Why it exists", "Use it when", "Read before", "Read after"}

var cardKinds = map[string]bool{
	"Concept": true, "How-to": true, "Reference": true, "Operations": true,
	"Decision record": true, "Record": true, "Index": true,
}

// TestDocsOpeningCard: docs/ pages open with a title and six-line card.
func TestDocsOpeningCard(t *testing.T) {
	for rel, p := range standardPages(t) {
		if rel == "README.md" {
			continue // repository front page has the concise entry path below
		}
		lines := strings.Split(p.body, "\n")
		i := 0
		for i < len(lines) && strings.TrimSpace(lines[i]) == "" {
			i++
		}
		if i >= len(lines) || !strings.HasPrefix(lines[i], "# ") {
			t.Errorf("%s: the first line must be the page title (# Title)", rel)
			continue
		}
		i++
		for i < len(lines) && strings.TrimSpace(lines[i]) == "" {
			i++
		}
		var card []string
		for i < len(lines) && strings.HasPrefix(lines[i], ">") {
			card = append(card, strings.TrimSpace(strings.TrimPrefix(lines[i], ">")))
			i++
		}
		var items []string
		for _, c := range card {
			if strings.HasPrefix(c, "- **") {
				items = append(items, c)
			} else if c != "" && len(items) > 0 {
				items[len(items)-1] += " " + c
			}
		}
		if len(items) != len(cardLabels) {
			t.Errorf("%s: the opening card must hold exactly %d labeled lines (%s), found %d", rel, len(cardLabels), strings.Join(cardLabels, ", "), len(items))
			continue
		}
		for k, label := range cardLabels {
			prefix := "- **" + label + ":**"
			if !strings.HasPrefix(items[k], prefix) {
				t.Errorf("%s: opening card line %d must start %q", rel, k+1, prefix)
				continue
			}
			val := strings.TrimSpace(strings.TrimPrefix(items[k], prefix))
			if val == "" {
				t.Errorf("%s: opening card %q is empty", rel, label)
			}
			if label == "Kind" && !cardKinds[strings.TrimSuffix(val, ".")] {
				t.Errorf("%s: Kind %q is not one of the kinds in docs/style-guide.md", rel, val)
			}
		}
	}
}

func TestREADMEConciseEntryPaths(t *testing.T) {
	readme := loadPages(t)["README.md"].body
	if !strings.HasPrefix(readme, "# probectl\n") {
		t.Fatal("README must open with its title")
	}
	opening, _, ok := strings.Cut(readme, "## What probectl is")
	if !ok {
		t.Fatal("README lost its product introduction")
	}
	if strings.Contains(opening, "> - **Kind:**") ||
		strings.Contains(opening, "> - **What it is:**") ||
		strings.Contains(opening, "> - **Read before:**") {
		t.Fatal("README front page regained the documentation metadata card")
	}
	for _, path := range []string{"docs/ops/install-front-door.md", "docs/getting-started.md"} {
		if !strings.Contains(opening, "]("+path+")") {
			t.Errorf("README opening lost next-step link %q", path)
		}
	}
}

type glossaryTerm struct {
	spelling string
	anchor   string
	rx       *regexp.Regexp
}

var termsComment = regexp.MustCompile(`^<!--\s*terms:\s*(.+?)\s*-->$`)

func loadGlossaryTerms(t *testing.T) []glossaryTerm {
	t.Helper()
	b, err := os.ReadFile("glossary.md")
	if err != nil {
		t.Fatalf("read glossary.md: %v", err)
	}
	var out []glossaryTerm
	lines := strings.Split(string(b), "\n")
	anchorCount := map[string]int{}
	for i, line := range lines {
		h := headingLine.FindStringSubmatch(line)
		if h == nil {
			continue
		}
		s := slug(headingText(h[2]))
		anchor := s
		if n := anchorCount[s]; n > 0 {
			anchor = s + "-" + strconv.Itoa(n)
		}
		anchorCount[s]++
		j := i + 1
		for j < len(lines) && strings.TrimSpace(lines[j]) == "" {
			j++
		}
		if j >= len(lines) {
			continue
		}
		m := termsComment.FindStringSubmatch(strings.TrimSpace(lines[j]))
		if m == nil {
			continue
		}
		for _, sp := range strings.Split(m[1], ",") {
			sp = strings.TrimSpace(sp)
			if sp == "" {
				continue
			}
			out = append(out, glossaryTerm{
				spelling: sp,
				anchor:   anchor,
				rx:       regexp.MustCompile(`(^|[^\w-])` + regexp.QuoteMeta(sp) + `($|[^\w-])`),
			})
		}
	}
	if len(out) == 0 {
		t.Fatalf("glossary.md declares no enforced terms (<!-- terms: ... --> after a heading)")
	}
	return out
}

// TestDocsGlossaryTermsLinkedOnFirstUse: the first time a page uses a
// glossary term in prose, that use links to the term's glossary entry.
func TestDocsGlossaryTermsLinkedOnFirstUse(t *testing.T) {
	pages := standardPages(t)
	if len(pages) == 0 || (len(pages) == 1 && pages["docs/glossary.md"].rel != "") {
		return // nothing rewritten to the standard yet
	}
	terms := loadGlossaryTerms(t)
	for rel, p := range pages {
		if rel == "docs/glossary.md" {
			continue
		}
		dir := filepath.Dir(rel)
		glossRel := func(target string) (string, bool) {
			path, frag, _ := strings.Cut(target, "#")
			if path == "" {
				return "", false
			}
			if filepath.ToSlash(filepath.Clean(filepath.Join(dir, path))) != "docs/glossary.md" {
				return "", false
			}
			return frag, true
		}
		done := map[string]bool{}
		proseLines(p.body, func(n int, line string) {
			if headingLine.MatchString(line) {
				return
			}
			line = inlineCode.ReplaceAllStringFunc(line, func(s string) string { return strings.Repeat(" ", len(s)) })
			links := mdLink.FindAllStringSubmatchIndex(line, -1)
			for _, term := range terms {
				if done[term.anchor] {
					continue
				}
				for _, loc := range term.rx.FindAllStringIndex(line, -1) {
					pos := loc[0]
					inLink, linked, skip := false, false, false
					for _, l := range links {
						if pos >= l[0] && pos < l[1] {
							inLink = true
							textEnd := l[3]
							if pos >= textEnd { // inside the URL part
								skip = true
								break
							}
							frag, ok := glossRel(line[l[4]:l[5]])
							if ok && strings.EqualFold(frag, term.anchor) {
								linked = true
							} else if !ok {
								skip = true // link text to another page: not a use
							}
						}
					}
					if skip {
						continue
					}
					done[term.anchor] = true // one link per entry, whichever spelling comes first
					if !inLink || !linked {
						t.Errorf("%s:%d: first use of %q must link to glossary.md#%s", rel, n, term.spelling, term.anchor)
					}
					break
				}
			}
		})
	}
}

var bannedWords = regexp.MustCompile(`(?i)\b(simply|just)\b`)

// TestDocsAvoidBannedWords: "simply" and "just" tell a stuck reader the
// problem is them (docs/style-guide.md, Sentences).
func TestDocsAvoidBannedWords(t *testing.T) {
	for rel, p := range standardPages(t) {
		proseLines(p.body, func(n int, line string) {
			line = inlineCode.ReplaceAllString(line, "")
			line = mdLink.ReplaceAllString(line, "$1")
			if m := bannedWords.FindString(line); m != "" {
				t.Errorf("%s:%d: %q is banned by docs/style-guide.md", rel, n, m)
			}
		})
	}
}

// A tool moves the line numbers that the docs cite when the code moves. It once left seven ranges that ran
// backwards ("lines 176 to 158"), which point a reader at nothing (DPR-1349).
var citedRange = regexp.MustCompile(`(?:\blines? |\.[a-z]+:)(\d+)(?: to |[-–])(\d+)`)

func TestDocsCitedRangesRunForward(t *testing.T) {
	seen := 0
	for rel, page := range loadPages(t) {
		for _, m := range citedRange.FindAllStringSubmatch(page.body, -1) {
			seen++
			from, _ := strconv.Atoi(m[1])
			to, _ := strconv.Atoi(m[2])
			if from > to {
				t.Errorf("%s cites %q", rel, m[0])
			}
		}
	}
	if seen < 200 {
		t.Fatalf("only %d ranges were found, so the test reads the pages wrongly", seen)
	}
}
