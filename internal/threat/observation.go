// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package threat

import (
	"crypto/x509"
	"encoding/base64"
	"strconv"
	"strings"
	"time"
)

// FromCanaryAttributes builds a TLSObservation from the captured TLS attributes
// of a synthetic test (S13's attachTLS, extended for S27): a web address, or a
// phone server reached over TLS. It REUSES the already-captured handshake — it
// never opens a new connection. Returns ok=false when the result carried no TLS.
func FromCanaryAttributes(target string, attrs map[string]string, observedAt time.Time) (TLSObservation, bool) {
	version := attrs["tls.protocol.version"]
	if version == "" {
		return TLSObservation{}, false
	}
	source := "http"
	if attrs["network.protocol.name"] == "sip" {
		source = "sip"
	}
	obs := TLSObservation{
		Target:     target,
		Source:     source,
		TLSVersion: version,
		Cipher:     attrs["tls.cipher.suite"], // renamed from tls.cipher (ARCH-001: OTel standard name)
		JA3:        attrs["tls.ja3"],
		JA3S:       attrs["tls.ja3s"],
		ObservedAt: observedAt,
		State:      PostureObserved,
		Visibility: "synthetic_handshake",
		Capture:    source,
		Confidence: 100,
	}
	if v, ok := attrs["probectl.tls.server.verified"]; ok {
		if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			obs.Verified = &b
		}
	}
	if raw := attrs["probectl.tls.server.cert"]; raw != "" {
		if der, err := base64.StdEncoding.DecodeString(raw); err == nil {
			if cert, err := x509.ParseCertificate(der); err == nil {
				obs.Leaf = cert
			}
		}
	}
	return obs, true
}
