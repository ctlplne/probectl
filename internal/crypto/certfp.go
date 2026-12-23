// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package crypto

import (
	"crypto/fips140"
	"crypto/sha1" //nolint:gosec // SHA1 here is a certificate FINGERPRINT identifier (the abuse.ch SSLBL / CT-log scheme), never a security primitive.
	"crypto/x509"
	"encoding/hex"
)

// CertSHA1 returns the lowercase hex SHA1 fingerprint of a certificate's DER
// encoding — the identifier scheme abuse.ch SSLBL uses for malicious-server-cert
// IOCs (S28). It lives in internal/crypto so the threat plane can fingerprint a
// captured leaf WITHOUT importing crypto/sha1 directly (the FIPS import guard keeps
// hash primitives here). SHA1 is used ONLY as a non-secret content identifier to
// match an external feed's scheme — not for any integrity or signature decision.
// It therefore steps outside Go's strict FIPS mode, which allows no SHA-1 at all.
func CertSHA1(cert *x509.Certificate) string {
	if cert == nil || len(cert.Raw) == 0 {
		return ""
	}
	var sum [sha1.Size]byte
	fips140.WithoutEnforcement(func() {
		sum = sha1.Sum(cert.Raw) //nolint:gosec // fingerprint identifier (see package doc), not a security primitive
	})
	return hex.EncodeToString(sum[:])
}
