// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"testing"
)

// openAPISchema is the part of a JSON schema this check follows.
type openAPISchema struct {
	Ref        string                   `json:"$ref"`
	AllOf      []openAPISchema          `json:"allOf"`
	Properties map[string]openAPISchema `json:"properties"`
	Items      *openAPISchema           `json:"items"`
}

// DPR-1110: `oncall alerts`, `tags list` and 46 other list commands printed
// blank columns, because their items have no id, name, status or summary. A
// list command either names columns its items have, or its items fill the
// default ones.
func TestListCommandsFillTheirColumns(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "control", "openapi.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		// A path item also holds arrays such as parameters, so each entry stays
		// raw until its operation is read.
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]openAPISchema `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var props func(s openAPISchema) map[string]openAPISchema
	props = func(s openAPISchema) map[string]openAPISchema {
		if s.Ref != "" {
			return props(doc.Components.Schemas[path.Base(s.Ref)])
		}
		out := map[string]openAPISchema{}
		for _, part := range s.AllOf {
			for k, v := range props(part) {
				out[k] = v
			}
		}
		for k, v := range s.Properties {
			out[k] = v
		}
		return out
	}
	itemFields := func(route string) map[string]openAPISchema {
		var op struct {
			Responses map[string]struct {
				Content map[string]struct {
					Schema openAPISchema `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		}
		if json.Unmarshal(doc.Paths[route]["get"], &op) != nil {
			return nil
		}
		list, ok := props(op.Responses["200"].Content["application/json"].Schema)["items"]
		if !ok {
			return nil
		}
		for list.Ref != "" {
			list = doc.Components.Schemas[path.Base(list.Ref)]
		}
		if list.Items == nil {
			return nil
		}
		return props(*list.Items)
	}

	checked := 0
	for family, command := range surfaceCommands {
		for name, op := range command.Ops {
			fields := itemFields(op.Path)
			if op.Method != http.MethodGet || len(fields) == 0 {
				continue
			}
			checked++
			for _, c := range op.Columns {
				key, _, shown := column(c)
				field, ok := fields[key]
				if !ok {
					t.Errorf("probectl %s %s prints column %q, which %s does not return", family, name, key, op.Path)
				}
				if len(shown) == 0 || field.Items == nil {
					continue
				}
				nested := props(*field.Items)
				for _, f := range shown {
					if _, ok := nested[f]; !ok {
						t.Errorf("probectl %s %s shows %q of its %s, which %s does not return", family, name, f, key, op.Path)
					}
				}
			}
			if len(op.Columns) > 0 {
				continue
			}
			sample := map[string]any{}
			for f := range fields {
				sample[f] = "x"
			}
			if _, ok := fields["exporter_count"]; ok {
				sample["exporter_count"] = float64(1) // a count, which the table reads as a number
			}
			id, label, status, summary := genericDisplayFields(sample)
			blank := 0
			for _, cell := range []string{id, label, status, summary} {
				if cell == "" {
					blank++
				}
			}
			if id == "" || label == "" || blank > 1 {
				t.Errorf("probectl %s %s prints blank columns: give it Columns from %s", family, name, op.Path)
			}
		}
	}
	if checked < 60 {
		t.Fatalf("checked only %d list commands; the check has stopped seeing them", checked)
	}
}
