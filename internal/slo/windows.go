// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package slo

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/ctlplne/probectl/internal/incident"
)

// maxBurnWindows bounds a configured burn-rate ladder.
const maxBurnWindows = 6

// BurnLadder is a parsed burn-rate ladder for WithBurnWindows.
type BurnLadder struct{ windows []burnWindow }

// ParseBurnWindows reads a burn-rate ladder (PROBECTL_SLO_BURN_WINDOWS): a
// comma-separated list of name:long/short@burn:severity, such as
// "fast:1h/5m@14.4:critical,slow:3d/6h@1:warning". Each window alerts when the
// burn over both its long and its short window reaches burn. Durations use
// the OpenSLO units (s, m, h, d, w); the long window must exceed the short
// one; severity is critical, warning or info. An empty value is the default
// Google SRE ladder.
func ParseBurnWindows(raw string) (BurnLadder, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return BurnLadder{windows: append([]burnWindow(nil), defaultBurnWindows...)}, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > maxBurnWindows {
		return BurnLadder{}, fmt.Errorf("slo: at most %d burn-rate windows", maxBurnWindows)
	}
	out := make([]burnWindow, 0, len(parts))
	seen := map[string]bool{}
	for _, part := range parts {
		w, err := parseBurnWindow(strings.TrimSpace(part))
		if err != nil {
			return BurnLadder{}, err
		}
		if seen[w.name] {
			return BurnLadder{}, fmt.Errorf("slo: burn-rate window %q is named twice", w.name)
		}
		seen[w.name] = true
		out = append(out, w)
	}
	return BurnLadder{windows: out}, nil
}

func parseBurnWindow(part string) (burnWindow, error) {
	bad := fmt.Errorf("slo: burn-rate window %q: want name:long/short@burn:severity, such as fast:1h/5m@14.4:critical", part)
	name, rest, ok := strings.Cut(part, ":")
	if !ok || name == "" || !authoredName.MatchString(name) {
		return burnWindow{}, bad
	}
	windows, rest, ok := strings.Cut(rest, "@")
	if !ok {
		return burnWindow{}, bad
	}
	longRaw, shortRaw, ok := strings.Cut(windows, "/")
	if !ok {
		return burnWindow{}, bad
	}
	burnRaw, severityRaw, ok := strings.Cut(rest, ":")
	if !ok {
		return burnWindow{}, bad
	}
	long, errL := ParseWindow(longRaw)
	short, errS := ParseWindow(shortRaw)
	burn, errB := strconv.ParseFloat(burnRaw, 64)
	if errL != nil || errS != nil || errB != nil || burn <= 0 || burn > 1000 || short >= long {
		return burnWindow{}, bad
	}
	severity := incident.Severity(severityRaw)
	switch severity {
	case incident.SeverityCritical, incident.SeverityWarning, incident.SeverityInfo:
	default:
		return burnWindow{}, bad
	}
	return burnWindow{name: name, long: long, short: short, burn: burn, severity: severity}, nil
}

// WithBurnWindows replaces the engine's burn-rate ladder and returns the
// engine. Firing state is per window name, so a window that keeps its name
// keeps its latch.
func (e *Engine) WithBurnWindows(ladder BurnLadder) *Engine {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(ladder.windows) > 0 {
		e.windows = append([]burnWindow(nil), ladder.windows...)
	}
	return e
}
