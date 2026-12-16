// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package canary

import (
	"net"
	"net/url"
	"strings"
)

// PrivateTarget reports a target whose host is a literal private, loopback,
// link-local or ambiguous-numeric address, or a localhost name. Hostnames that
// RESOLVE to such addresses are still denied at dial time by the canary's own
// SSRF guard. The agent refuses a central test for which this is true unless
// the test carries AllowPrivateParam; the control plane uses the same answer
// to tell the operator before any agent refuses it.
func PrivateTarget(target string) bool {
	host := targetHost(target)
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	return NewTargetGuard(false).CheckHost(host) != nil
}

func targetHost(target string) string {
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(target); err == nil {
		return h
	}
	return strings.Trim(target, "[]")
}
