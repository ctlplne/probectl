// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestRegisterCollectorRefusesTokenInArguments(t *testing.T) {
	token := "pjt_" + strings.Repeat("a", 64)
	originalArgs := os.Args
	os.Args = []string{"probectl-control", "register-collector", "-token", token}
	t.Cleanup(func() { os.Args = originalArgs })
	if err := run("register-collector"); err == nil || !strings.Contains(err.Error(), "process arguments is refused") {
		t.Fatalf("early argv token refusal = %v", err)
	}
	for _, args := range [][]string{
		{"-token", token, "-plane", "ebpf"},
		{"--token=" + token, "-plane", "ebpf"},
	} {
		err := runRegisterCollector(context.Background(), nil, nil, nil, args)
		if err == nil || !strings.Contains(err.Error(), "process arguments is refused") || strings.Contains(err.Error(), token) {
			t.Fatalf("argv token refusal = %v", err)
		}
	}
	if err := runRegisterCollector(context.Background(), nil, nil, nil, []string{"-plane", "ebpf"}); err == nil || !strings.Contains(err.Error(), "-token-stdin") {
		t.Fatalf("missing stdin flag refusal = %v", err)
	}
}

func TestReadCollectorJoinTokenBoundedAndPrivate(t *testing.T) {
	token := "pjt_" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name  string
		input string
		want  string
	}{
		{name: "valid with newline", input: token + "\n", want: token},
		{name: "missing", input: ""},
		{name: "wrong shape", input: "pjt_secret"},
		{name: "multiple", input: token + "\n" + token},
		{name: "oversize", input: strings.Repeat("a", 129)},
		{name: "non hex", input: "pjt_" + strings.Repeat("g", 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readCollectorJoinToken(strings.NewReader(tc.input))
			if tc.want != "" && (err != nil || got != tc.want) {
				t.Fatalf("valid token read = %q, %v", got, err)
			}
			if tc.want == "" && (err == nil || got != "" || strings.Contains(err.Error(), tc.input) && tc.input != "") {
				t.Fatalf("invalid token read = %q, %v", got, err)
			}
		})
	}
}
