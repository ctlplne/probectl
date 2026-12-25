// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package httpbody

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadLimitedRejectsOversizeWithoutTruncation(t *testing.T) {
	body, err := ReadLimited(strings.NewReader("12345"), 5)
	if err != nil {
		t.Fatalf("exact limit should pass: %v", err)
	}
	if string(body) != "12345" {
		t.Fatalf("body = %q", body)
	}
	if _, err := ReadLimited(strings.NewReader("123456"), 5); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized body must return ErrTooLarge, got %v", err)
	}
}

func TestDecodeJSONRejectsTrailingValues(t *testing.T) {
	var dst struct {
		Name string `json:"name"`
	}
	if err := DecodeJSON(strings.NewReader(`{"name":"ok"}   `), 64, &dst); err != nil {
		t.Fatalf("single value with whitespace should pass: %v", err)
	}
	if dst.Name != "ok" {
		t.Fatalf("name = %q", dst.Name)
	}
	if err := DecodeJSON(strings.NewReader(`{"name":"ok"} {"name":"extra"}`), 64, &dst); !errors.Is(err, ErrTrailingJSON) {
		t.Fatalf("second JSON value must return ErrTrailingJSON, got %v", err)
	}
	if err := DecodeJSON(strings.NewReader(`{"name":"ok"} garbage`), 64, &dst); !errors.Is(err, ErrTrailingJSON) {
		t.Fatalf("trailing garbage must return ErrTrailingJSON, got %v", err)
	}
}

func TestDecodeJSONRejectsOversize(t *testing.T) {
	var dst map[string]string
	if err := DecodeJSON(strings.NewReader(`{"x":"`+strings.Repeat("a", 32)+`"}`), 16, &dst); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized JSON must return ErrTooLarge, got %v", err)
	}
}

func TestDecodeJSONStrictRejectsUnknownFields(t *testing.T) {
	var dst struct {
		Name string `json:"name"`
	}
	if err := DecodeJSONStrict(strings.NewReader(`{"name":"ok","extra":true}`), 64, &dst); err == nil {
		t.Fatal("strict JSON must reject unknown fields")
	}
	if err := DecodeJSON(strings.NewReader(`{"name":"ok","extra":true}`), 64, &dst); err != nil {
		t.Fatalf("compat JSON should allow unknown fields: %v", err)
	}
}

func TestDecodeHTTPJSONStrictUsesMaxBytesReader(t *testing.T) {
	var dst map[string]string
	req := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(`{"x":"`+strings.Repeat("a", 32)+`"}`))
	if err := DecodeHTTPJSONStrict(httptest.NewRecorder(), req, 16, &dst); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized HTTP JSON must return ErrTooLarge, got %v", err)
	}
}

// "invalid JSON request body" was all that the API said to somebody who wrote "to" instead of "recipients".
func TestExplainNamesWhatIsWrong(t *testing.T) {
	type channel struct {
		Recipients []string `json:"recipients"`
	}
	type body struct {
		Name     string  `json:"name"`
		Interval int     `json:"interval_seconds"`
		Limit    float64 `json:"limit"`
		Enabled  bool    `json:"enabled"`
		Channel  channel `json:"channel"`
	}
	for in, want := range map[string]string{
		`{"channel":{"to":["a"]}}`:              `there is no field "to"`,
		`{"interval_seconds":"s3cret"}`:         `the field "interval_seconds" has to be a whole number`,
		`{"limit":"s3cret"}`:                    `the field "limit" has to be a number`,
		`{"enabled":"s3cret"}`:                  `the field "enabled" has to be true or false`,
		`{"name":7}`:                            `the field "name" has to be a text`,
		`{"channel":{"recipients":"s3cret"}}`:   `the field "channel.recipients" has to be a list`,
		`{"channel":"s3cret"}`:                  `the field "channel" has to be an object`,
		`[1]`:                                   `the request body has to be an object`,
		``:                                      `the request body is empty`,
		`{"name":"a"`:                           `the request body ends in the middle of its JSON`,
		`{"name":"a",}`:                         `the request body is not valid JSON, from byte 13 on`,
		`{"name":"a"}{}`:                        `the request body holds more than one JSON value`,
		`{"` + strings.Repeat("x", 90) + `":1}`: ``,
	} {
		var dst body
		err := DecodeJSONStrict(strings.NewReader(in), 1<<10, &dst)
		if err == nil {
			t.Fatalf("%s was taken", in)
		}
		if got := Explain(err); got != want || strings.Contains(got, "s3cret") {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}
