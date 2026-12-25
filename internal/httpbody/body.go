// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package httpbody provides shared fail-closed HTTP body readers.
package httpbody

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"reflect"
	"strings"
)

// FormSafeContentType reports whether the request body carries one of the CORS
// "simple" request content-types an HTML form can send WITHOUT a preflight
// (text/plain, application/x-www-form-urlencoded, multipart/form-data). A
// cookie-authenticated JSON mutation must refuse these, or a cross-/same-site
// page could drive the request past SameSite=Lax with no preflight (AUTHZ-05).
// Any other type (application/json, …) forces a preflight the deployment does
// not CORS-allow. An absent Content-Type is not form-safe.
func FormSafeContentType(r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	switch mt {
	case "text/plain", "application/x-www-form-urlencoded", "multipart/form-data":
		return true
	}
	return false
}

const (
	// MaxClientResponseBodyBytes is the shared cap for successful HTTP responses
	// that a probectl CLI or SDK call buffers in memory.
	MaxClientResponseBodyBytes int64 = 32 << 20
	// MaxClientErrorResponseBodyBytes is the tighter shared cap for error
	// envelopes buffered only to decode a bounded diagnostic.
	MaxClientErrorResponseBodyBytes int64 = 1 << 20
)

var (
	// ErrTooLarge means an HTTP body exceeded the configured cap.
	ErrTooLarge = errors.New("httpbody: body too large")
	// ErrTrailingJSON means a JSON body contained more than one top-level value.
	ErrTrailingJSON = errors.New("httpbody: trailing JSON value")
)

// ReadLimited reads at most maxBytes bytes from r. It reads maxBytes+1 bytes internally
// so an oversized body is rejected with ErrTooLarge rather than silently
// truncated to a prefix.
func ReadLimited(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 {
		return nil, fmt.Errorf("httpbody: negative limit %d", maxBytes)
	}
	b, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, ErrTooLarge
	}
	return b, nil
}

// DecodeJSON reads a bounded JSON body and decodes exactly one top-level value.
// Trailing whitespace is allowed; trailing garbage or a second JSON value is
// rejected.
func DecodeJSON(r io.Reader, maxBytes int64, dst any) error {
	body, err := ReadLimited(r, maxBytes)
	if err != nil {
		return err
	}
	return decodeOneJSON(bytes.NewReader(body), dst, false)
}

// DecodeJSONStrict is DecodeJSON plus unknown-field rejection for
// probectl-owned REST schemas. Use DecodeJSON for third-party/extensible
// schemas such as SCIM and vendor webhooks.
func DecodeJSONStrict(r io.Reader, maxBytes int64, dst any) error {
	body, err := ReadLimited(r, maxBytes)
	if err != nil {
		return err
	}
	return decodeOneJSON(bytes.NewReader(body), dst, true)
}

// DecodeHTTPJSON decodes one HTTP JSON body with http.MaxBytesReader. It keeps
// unknown fields for compatibility with extensible third-party schemas.
func DecodeHTTPJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	if maxBytes < 0 {
		return fmt.Errorf("httpbody: negative limit %d", maxBytes)
	}
	return decodeOneJSON(http.MaxBytesReader(w, r.Body, maxBytes), dst, false)
}

// DecodeHTTPJSONStrict is DecodeHTTPJSON plus unknown-field rejection for
// probectl-owned REST request schemas.
func DecodeHTTPJSONStrict(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	if maxBytes < 0 {
		return fmt.Errorf("httpbody: negative limit %d", maxBytes)
	}
	return decodeOneJSON(http.MaxBytesReader(w, r.Body, maxBytes), dst, true)
}

func decodeOneJSON(r io.Reader, dst any, strict bool) error {
	dec := json.NewDecoder(r)
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return normalizeDecodeError(err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != nil {
		if err == io.EOF {
			return nil
		}
		if errors.Is(normalizeDecodeError(err), ErrTooLarge) {
			return ErrTooLarge
		}
		return ErrTrailingJSON
	}
	return ErrTrailingJSON
}

func normalizeDecodeError(err error) error {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return ErrTooLarge
	}
	return err
}

// Explain says in words what is wrong with a JSON body: by the names of its fields, never by their values.
// It is empty when there is nothing better to say than that the body cannot be read.
func Explain(err error) string {
	var syntax *json.SyntaxError
	var kind *json.UnmarshalTypeError
	switch {
	case errors.Is(err, io.EOF):
		return "the request body is empty"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "the request body ends in the middle of its JSON"
	case errors.Is(err, ErrTrailingJSON):
		return "the request body holds more than one JSON value"
	case errors.As(err, &syntax):
		return fmt.Sprintf("the request body is not valid JSON, from byte %d on", syntax.Offset)
	case errors.As(err, &kind) && kind.Field != "":
		return fmt.Sprintf("the field %q has to be %s", kind.Field, kindInWords(kind.Type))
	case errors.As(err, &kind):
		return "the request body has to be " + kindInWords(kind.Type)
	}
	if name, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok && len(name) <= 80 {
		return "there is no field " + name
	}
	return ""
}

func kindInWords(t reflect.Type) string {
	switch t.Kind() {
	case reflect.String:
		return "a text"
	case reflect.Bool:
		return "true or false"
	case reflect.Slice, reflect.Array:
		return "a list"
	case reflect.Struct, reflect.Map:
		return "an object"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "a whole number"
	case reflect.Float32, reflect.Float64:
		return "a number"
	default:
		return "of another kind"
	}
}
