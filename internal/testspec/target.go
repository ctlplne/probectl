// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package testspec

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// TargetError says why no agent could run a test against its target. It is a
// type of its own so an edit that leaves an already-saved target alone can
// still go through: only a new target has to be one an agent can use.
type TargetError struct{ reason string }

func (e *TargetError) Error() string { return e.reason }

func targetErrorf(format string, args ...any) error {
	return &TargetError{reason: fmt.Sprintf(format, args...)}
}

// CheckTarget refuses a target its test type could never probe. Without it a
// typing slip, or a label that only looks like an address, was saved, failed
// every run and paged someone (DPR-1099). It checks the shape the agent's own
// plugins need and resolves nothing.
func CheckTarget(s Spec) error {
	switch s.Type {
	case "icmp":
		return checkHost(strings.Trim(s.Target, "[]"))
	case "dns":
		if s.Target == "." {
			return nil // the root zone is a valid query name
		}
		return checkHost(s.Target)
	case "tcp", "udp", "voice":
		return checkSocketTarget(s)
	case "sip": // a phone server has a usual port, so none has to be given
		if _, _, err := net.SplitHostPort(s.Target); err == nil {
			return checkSocketTarget(s)
		}
		return checkHost(strings.Trim(s.Target, "[]"))
	case "http":
		return checkURLTarget(s.Target)
	}
	return nil
}

func checkSocketTarget(s Spec) error {
	host, port, err := net.SplitHostPort(s.Target)
	if err != nil {
		if host, port = s.Target, s.Params["port"]; port == "" {
			return targetErrorf("a %s target needs a port, such as db.example.com:5432", s.Type)
		}
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return targetErrorf("the target's port must be a number from 1 to 65535, not %q", port)
	}
	return checkHost(host)
}

func checkURLTarget(target string) error {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return targetErrorf("an http target must be a full address, such as https://example.com/health")
	}
	return checkHost(u.Hostname())
}

// checkHost accepts an IP address or a name a resolver could look up. Names
// may hold underscores, which service records use, and letters of any script.
func checkHost(host string) error {
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	name := strings.TrimSuffix(host, ".")
	if name == "" || len(name) > 253 {
		return targetErrorf("the target must be one host name or IP address of up to 253 characters")
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return targetErrorf("the target %q is not a host name: each part between dots needs 1 to 63 characters", host)
		}
		for _, r := range label {
			if r != '-' && r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) {
				found := strconv.Quote(string(r))
				if unicode.IsSpace(r) {
					found = "a space"
				}
				return targetErrorf("the target must be one host name or IP address; %q contains %s", host, found)
			}
		}
	}
	return nil
}

// Addressable reports whether text that came from telemetry names something a
// test can reach: an IP address, a dotted name, a name with a port, or a web
// address. A bare word is not enough. Incidents also carry labels, such as a
// service level's name, a pair of hosts or a policy's ID.
func Addressable(text string) bool {
	if strings.Contains(text, "://") {
		return checkURLTarget(text) == nil
	}
	if _, _, err := net.SplitHostPort(text); err == nil {
		return checkSocketTarget(Spec{Target: text}) == nil
	}
	_, err := netip.ParseAddr(text)
	return err == nil || strings.Contains(strings.TrimSuffix(text, "."), ".") && checkHost(text) == nil
}
