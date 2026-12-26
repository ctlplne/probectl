// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package docs

import (
	"regexp"
	"strings"
	"testing"
)

// A label of a flowchart that is not in quotation marks holds no bracket: Mermaid takes it for the shape of the next
// box, and the page shows "Syntax error in text" instead of the diagram. The text on an arrow (-- text -->) may.
var (
	quotedLabel  = regexp.MustCompile(`([\[({|]|--\s*|==\s*|-\.\s*)"[^"]*"`)
	shapeLabel   = regexp.MustCompile(`\w\s?(?:\[\(|\[\[|\(\[|\(\(|\{\{|\[|\(|\{)([^\])}]*)`)
	pipeLabel    = regexp.MustCompile(`\|([^|]*)\|`)
	subgraphName = regexp.MustCompile(`^\s*subgraph\s+([^\[]*)`)
)

func brokenLabel(line string) string {
	if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "%%") || strings.HasPrefix(trimmed, "classDef ") || strings.HasPrefix(trimmed, "style ") || strings.HasPrefix(trimmed, "linkStyle ") {
		return ""
	}
	line = quotedLabel.ReplaceAllString(line, "${1}quoted")
	for _, label := range []*regexp.Regexp{shapeLabel, pipeLabel, subgraphName} {
		for _, found := range label.FindAllStringSubmatch(line, -1) {
			if strings.ContainsAny(found[1], `()[]{}"`) {
				return found[1]
			}
		}
	}
	return ""
}

func TestDocsDiagramsCanBeDrawn(t *testing.T) {
	// What Mermaid 11.17.2, the version of docs.probectl.com, says to each of these lines.
	for line, drawn := range map[string]bool{
		`A[x (y)] --> B`: false, `A["x (y)"] --> B`: true, `A(x [y]) --> B`: false, `A{x (y)} --> B`: false, `A[(db (x))] --> B`: false, `A[(db)] --> B`: true,
		`A[[x (y)]] --> B`: false, `A[[x]] --> B`: true, `A((x)) --> B`: true, `A -->|x (y)| B`: false, `A -->|"x (y)"| B`: true, `A -- x (y) --> B`: true,
		`A[x "y"] --> B`: false, `subgraph x (y)`: false, `subgraph S [x (y)]`: false, `subgraph S ["x (y)"]`: true, `A[x: y / z, w<br/>v] --> B`: true,
	} {
		if (brokenLabel(line) == "") != drawn {
			t.Errorf("%s: %q, and Mermaid draws it: %t", line, brokenLabel(line), drawn)
		}
	}
	diagrams := 0
	for _, page := range loadPages(t) {
		inside, flowchart := false, false
		for n, line := range strings.Split(page.body, "\n") {
			switch {
			case strings.HasPrefix(line, "```mermaid"):
				inside, flowchart = true, false
				diagrams++
			case strings.HasPrefix(line, "```"):
				inside = false
			case inside && (strings.HasPrefix(line, "flowchart") || strings.HasPrefix(line, "graph")):
				flowchart = true
			case inside && flowchart:
				if label := brokenLabel(line); label != "" {
					t.Errorf("%s:%d: put this label into quotation marks, or the page shows an error instead of the diagram: %s", page.rel, n+1, label)
				}
			}
		}
	}
	if diagrams < 25 {
		t.Errorf("only %d diagrams were read", diagrams)
	}
}
