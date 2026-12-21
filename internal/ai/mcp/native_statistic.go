// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package mcp

import (
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
)

// NativeStatistic is a measured or server-computed number in a native result:
// a latency, ratio, model mean, deviation or score. It is never sender text.
//
// Mandatory full redaction reads a native result as text. A plain decimal such
// as 0.4111111111111111 carries a Luhn-valid card-shaped digit run, and the
// always-on PAN floor masks that run in place, outside any JSON string, so the
// document no longer parses and the whole tool fails. Exponent form keeps the
// JSON number and its exact value, and every digit run in it ends at the
// exponent's letter rather than at a word boundary, so no built-in text shape
// can match inside the number. Free text, labels and sender identifiers keep
// full redaction; only typed numbers receive this encoding.
type NativeStatistic float64

// MarshalJSON writes the shortest exponent form that round-trips the value.
func (value NativeStatistic) MarshalJSON() ([]byte, error) {
	v := float64(value)
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return nil, errors.New("invalid native statistic")
	}
	return strconv.AppendFloat(nil, v, 'e', -1, 64), nil
}

// NativeStatisticRef converts an optional number, keeping absence absent.
func NativeStatisticRef(value *float64) *NativeStatistic {
	if value == nil {
		return nil
	}
	out := NativeStatistic(*value)
	return &out
}

// maxNativeMeasurementExponent bounds a rewritten exponent to four digits, far
// beyond float64 and stored numeric ranges, so no exponent becomes a long run.
const maxNativeMeasurementExponent = 9999

// NativeMeasurements rewrites a measured result document so mandatory full
// redaction cannot break it. Every fractional or exponent number becomes the
// same value in scientific notation, digit for digit, with one leading digit,
// so no digit run in it ends at a word boundary. Strings, object keys,
// integers and layout are copied byte for byte: text keeps full redaction and
// an integer keeps the card floor. A tool opts in only for a document whose
// numbers are measurements, such as an agent's stored result.
func NativeMeasurements(raw []byte) (json.RawMessage, error) {
	if !json.Valid(raw) {
		return nil, errors.New("invalid native measurement document")
	}
	out := make([]byte, 0, len(raw)+len(raw)/8)
	for i := 0; i < len(raw); {
		switch c := raw[i]; {
		case c == '"':
			end := i + 1
			for raw[end] != '"' {
				if raw[end] == '\\' {
					end++
				}
				end++
			}
			out = append(out, raw[i:end+1]...)
			i = end + 1
		case c == '-' || c >= '0' && c <= '9':
			end := i + 1
			for end < len(raw) && strings.IndexByte("0123456789+-.eE", raw[end]) >= 0 {
				end++
			}
			var err error
			if out, err = appendScientific(out, string(raw[i:end])); err != nil {
				return nil, err
			}
			i = end
		default:
			out = append(out, c)
			i++
		}
	}
	return out, nil
}

// appendScientific writes one valid JSON number token. An integer is kept as
// written; any other token keeps every significant digit.
func appendScientific(out []byte, token string) ([]byte, error) {
	if !strings.ContainsAny(token, ".eE") {
		return append(out, token...), nil
	}
	sign, body := "", token
	if body[0] == '-' {
		sign, body = "-", body[1:]
	}
	exponent := 0
	if at := strings.IndexAny(body, "eE"); at >= 0 {
		value, err := strconv.Atoi(body[at+1:])
		if err != nil || value > maxNativeMeasurementExponent || value < -maxNativeMeasurementExponent {
			return nil, errors.New("native measurement exponent out of range")
		}
		exponent, body = value, body[:at]
	}
	whole, fraction, _ := strings.Cut(body, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	// The leading significant digit sits this many places from the ones digit.
	exponent += len(whole) - 1 - (len(whole) + len(fraction) - len(digits))
	if digits = strings.TrimRight(digits, "0"); digits == "" {
		return append(out, sign+"0e+00"...), nil
	}
	if exponent > maxNativeMeasurementExponent || exponent < -maxNativeMeasurementExponent {
		return nil, errors.New("native measurement exponent out of range")
	}
	out = append(out, sign...)
	out = append(out, digits[0])
	if len(digits) > 1 {
		out = append(out, '.')
		out = append(out, digits[1:]...)
	}
	out = append(out, 'e')
	if exponent < 0 {
		out, exponent = append(out, '-'), -exponent
	} else {
		out = append(out, '+')
	}
	if exponent < 10 {
		out = append(out, '0')
	}
	return strconv.AppendInt(out, int64(exponent), 10), nil
}
