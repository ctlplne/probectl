// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package testsupport

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"
)

// StartTLS starts a test server with a config of crypto.ServerTLSConfig. Such a config looks up its certificate for
// each connection, and httptest would add one of its own, show it to everybody who asks for an address (such a
// request names no host), and return it from server.Certificate.
func StartTLS(t testing.TB, server *httptest.Server, config *tls.Config) {
	t.Helper()
	own, err := config.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = config.Clone()
	server.TLS.Certificates = []tls.Certificate{*own}
	server.StartTLS()
}
