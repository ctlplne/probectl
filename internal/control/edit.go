// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
)

// editFields are the fields that the body of an edit names, in small letters.
type editFields map[string]bool

// decodeEdit reads the body of an edit into dst, and says which fields it names.
func decodeEdit(r *http.Request, dst any) (editFields, error) {
	var body json.RawMessage
	if err := decodeJSON(r, &body); err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err := decodeJSON(r, dst); err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, err // not reached: dst is a struct, so the body is an object
	}
	out := editFields{}
	for field := range fields {
		out[strings.ToLower(field)] = true
	}
	return out, nil
}

// keepLeftOut fills in what the edit does not name from what is saved, and says whether there was something. An edit
// of one field used to reset all others: a rule lost its channels that way, and a test the leave to go inside a network.
func keepLeftOut[T any](edit *T, saved T, fields editFields) (kept bool) {
	to, from := reflect.ValueOf(edit).Elem(), reflect.ValueOf(saved)
	for i := range to.NumField() {
		field := to.Type().Field(i)
		if name, _, _ := strings.Cut(field.Tag.Get("json"), ","); name != "" && field.IsExported() && !fields[name] {
			to.Field(i).Set(from.Field(i))
			kept = true
		}
	}
	return kept
}
