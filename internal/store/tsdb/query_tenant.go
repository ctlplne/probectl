// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package tsdb

import (
	"errors"
	"strconv"
	"strings"
)

// ErrQueryTenantAmbiguous refuses to route a PromQL query whose tenant_id
// matchers do not pin exactly one tenant: a regex or negative tenant matcher,
// or two different tenants, could read series held in more than one plane.
var ErrQueryTenantAmbiguous = errors.New("tsdb: a routed metrics query must pin exactly one tenant_id")

// queryTenant returns the one tenant a PromQL query is pinned to. Every
// tenant_id label matcher in it must be an equality on the same non-empty
// value. A query with no tenant_id matcher (or only tenant_id="", which
// selects series without the label) names no tenant. A label name may be
// quoted; strings, grouping clauses such as by (tenant_id) and comments are
// not matchers.
func queryTenant(promql string) (tenant string, pinned bool, err error) {
	tokens, err := lexPromQL(promql)
	if err != nil {
		return "", false, err
	}
	global := false
	depth := 0
	for i, tok := range tokens {
		switch {
		case tok.kind == tokPunct && tok.text == "{":
			depth++
		case tok.kind == tokPunct && tok.text == "}":
			depth--
		case (tok.kind == tokIdent || tok.kind == tokString) && tok.text == TenantLabel && depth > 0 &&
			i+2 < len(tokens) && tokens[i+1].kind == tokOp && tokens[i+2].kind == tokString:
			// A label name may be quoted (Prometheus 3 UTF-8 names).
			if tokens[i+1].text != "=" {
				return "", false, ErrQueryTenantAmbiguous
			}
			value := tokens[i+2].text
			switch {
			case value == "":
				global = true
			case tenant == "":
				tenant = value
			case tenant != value:
				return "", false, ErrQueryTenantAmbiguous
			}
		}
	}
	if tenant != "" && global {
		return "", false, ErrQueryTenantAmbiguous
	}
	return tenant, tenant != "", nil
}

type tokKind int

const (
	tokIdent tokKind = iota
	tokOp
	tokString
	tokPunct
)

type token struct {
	kind tokKind
	text string // a string token holds its unquoted value
}

// lexPromQL splits PromQL into identifiers, matcher operators, strings and
// other punctuation, which is all queryTenant needs.
func lexPromQL(src string) ([]token, error) {
	var out []token
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case isIdentStart(c):
			j := i + 1
			for j < len(src) && isIdentPart(src[j]) {
				j++
			}
			out = append(out, token{kind: tokIdent, text: src[i:j]})
			i = j
		case c == '"' || c == '\'' || c == '`':
			value, n, err := unquotePromQL(src[i:])
			if err != nil {
				return nil, err
			}
			out = append(out, token{kind: tokString, text: value})
			i += n
		case c == '=' || c == '!':
			op := string(c)
			if i+1 < len(src) && (src[i+1] == '~' || src[i+1] == '=') {
				op += string(src[i+1])
			}
			if op == "!" {
				return nil, ErrQueryTenantAmbiguous
			}
			out = append(out, token{kind: tokOp, text: op})
			i += len(op)
		default:
			out = append(out, token{kind: tokPunct, text: string(c)})
			i++
		}
	}
	return out, nil
}

func isIdentStart(c byte) bool {
	return c == '_' || c == ':' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentPart(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') }

// unquotePromQL reads the string literal at the start of s and returns its
// value and length. Double- and single-quoted strings take Go escapes; a
// backtick string is raw.
func unquotePromQL(s string) (string, int, error) {
	quote := s[0]
	if quote == '`' {
		end := strings.IndexByte(s[1:], '`')
		if end < 0 {
			return "", 0, ErrQueryTenantAmbiguous
		}
		return s[1 : end+1], end + 2, nil
	}
	var value strings.Builder
	rest := s[1:]
	for len(rest) > 0 {
		if rest[0] == quote {
			return value.String(), len(s) - len(rest) + 1, nil
		}
		r, _, tail, err := strconv.UnquoteChar(rest, quote)
		if err != nil {
			return "", 0, ErrQueryTenantAmbiguous
		}
		value.WriteRune(r)
		rest = tail
	}
	return "", 0, ErrQueryTenantAmbiguous
}
