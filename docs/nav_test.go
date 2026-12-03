// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package docs

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The published docs site reads nav.json from main and draws its sidebar from
// it, so a push that touches docs/ changes the sidebar with no site deploy and
// no second review. These limits are the ones the site enforces on its side: a
// file that breaks them is ignored there and the previous sidebar stays up, so
// the mistake has to fail here, before it is pushed.
const (
	navSchema      = "probectl.io/docs-nav/v1"
	navMaxSections = 40
	navMaxItems    = 400
	navMaxText     = 120
)

var navRoute = regexp.MustCompile(`^[a-z0-9][a-z0-9/_.-]*$`)

type navItem struct {
	Route string `json:"route"`
	Label string `json:"label"`
}

type navFile struct {
	Schema   string   `json:"schema"`
	Start    *navItem `json:"start"`
	Sections []struct {
		Title string    `json:"title"`
		Items []navItem `json:"items"`
	} `json:"sections"`
}

func TestDocsNavEveryRouteResolves(t *testing.T) {
	raw, err := os.ReadFile("nav.json")
	if err != nil {
		t.Fatalf("read nav.json: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var nav navFile
	if err := dec.Decode(&nav); err != nil {
		t.Fatalf("nav.json does not parse: %v", err)
	}
	if nav.Schema != navSchema {
		t.Fatalf("nav.json schema = %q, want %q", nav.Schema, navSchema)
	}
	if n := len(nav.Sections); n == 0 || n > navMaxSections {
		t.Fatalf("nav.json has %d sections, want 1 to %d", n, navMaxSections)
	}

	checkItem := func(where string, it navItem) {
		t.Helper()
		if msg := navItemProblem(it); msg != "" {
			t.Errorf("%s: route %q: %s", where, it.Route, msg)
		}
	}

	if nav.Start == nil {
		t.Errorf("nav.json has no start entry: the docs home would not say where a new reader begins")
	} else {
		checkItem("start", *nav.Start)
	}

	seen := map[string]string{}
	titles := map[string]bool{}
	total := 0
	for _, sec := range nav.Sections {
		title := strings.TrimSpace(sec.Title)
		if title == "" || len(title) > navMaxText {
			t.Errorf("section title %q must be 1 to %d characters", sec.Title, navMaxText)
		}
		if titles[title] {
			t.Errorf("section %q appears twice", title)
		}
		titles[title] = true
		if len(sec.Items) == 0 {
			t.Errorf("section %q has no items", title)
		}
		for _, it := range sec.Items {
			total++
			checkItem("section "+title, it)
			// The site derives previous/next and the open section from the
			// route, so one route can only sit in one place.
			if prev, dup := seen[it.Route]; dup {
				t.Errorf("route %q is listed in both %q and %q", it.Route, prev, title)
			}
			seen[it.Route] = title
		}
	}
	if total > navMaxItems {
		t.Errorf("nav.json lists %d items, the site accepts at most %d", total, navMaxItems)
	}
	if nav.Start != nil && seen[nav.Start.Route] == "" {
		t.Errorf("start route %q is not in any section", nav.Start.Route)
	}
}

// navItemProblem reports why the site would refuse or 404 an entry.
func navItemProblem(it navItem) string {
	label := strings.TrimSpace(it.Label)
	switch {
	case label == "" || len(label) > navMaxText:
		return "label must be 1 to 120 characters"
	case !navRoute.MatchString(it.Route) || strings.Contains(it.Route, ".."):
		return "route must be a lower-case docs path without .md"
	case strings.HasSuffix(it.Route, ".md") || strings.HasSuffix(it.Route, "/"):
		return "route is the docs path without .md or a trailing slash"
	}
	if it.Route == "readme" {
		if _, err := os.Stat(filepath.Join("..", "README.md")); err != nil {
			return "README.md is missing"
		}
		return ""
	}
	// The site serves docs/<route>.md, or a listing when <route> is a folder.
	// Lower-case routes mean a file with capitals in its name cannot be linked.
	if navExactFile(it.Route + ".md") {
		return ""
	}
	if st, err := os.Stat(filepath.FromSlash(it.Route)); err == nil && st.IsDir() && navExactFile(it.Route) {
		return ""
	}
	return "no docs/" + it.Route + ".md and no docs/" + it.Route + "/ folder (names are case-sensitive on the site)"
}

// navExactFile is a case-sensitive existence check: macOS would otherwise
// accept a route whose case differs from the file GitHub serves.
func navExactFile(rel string) bool {
	dir := "."
	for _, part := range strings.Split(rel, "/") {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return false
		}
		found := false
		for _, e := range entries {
			if e.Name() == part {
				found = true
				break
			}
		}
		if !found {
			return false
		}
		dir = filepath.Join(dir, part)
	}
	return true
}
