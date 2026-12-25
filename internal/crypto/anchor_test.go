// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func derOf(t *testing.T, certificate []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(certificate)
	if block == nil {
		t.Fatalf("no certificate in %q", certificate)
	}
	return block.Bytes
}

// signed makes a certificate that parent signed; without a parent it signs itself.
func signed(t *testing.T, name string, isCA bool, parent *x509.Certificate, by *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: isCA, BasicConstraintsValid: true, DNSNames: []string{name}}
	if parent == nil {
		parent, by = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, by)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestAClientGoesOnTrustingTheAuthority(t *testing.T) {
	root, rootKey := signed(t, "root", true, nil, nil)
	between, betweenKey := signed(t, "between", true, root, rootKey)
	leaf, _ := signed(t, "server", false, between, betweenKey)
	direct, _ := signed(t, "server", false, root, rootKey)
	alone, _ := signed(t, "server", false, nil, nil)
	knows, empty := x509.NewCertPool(), x509.NewCertPool()
	knows.AddCert(root)
	knowsTheServer := x509.NewCertPool()
	knowsTheServer.AddCert(alone)
	for name, tc := range map[string]struct {
		sent  []*x509.Certificate
		roots *x509.CertPool
		want  *x509.Certificate
	}{
		"the computer knows the authority, and the server sends only itself":    {[]*x509.Certificate{direct}, knows, root},
		"the computer knows the root of a longer chain":                         {[]*x509.Certificate{leaf, between}, knows, root},
		"nobody knows the authority, and the server sends it":                   {[]*x509.Certificate{direct, root}, empty, root},
		"nobody knows the root, and the server sends what is below it":          {[]*x509.Certificate{leaf, between}, empty, between},
		"a server that signed itself has nothing better":                        {[]*x509.Certificate{alone}, empty, alone},
		"nor when the computer trusts just that certificate":                    {[]*x509.Certificate{alone}, knowsTheServer, alone},
		"a chain with a gap leads to no root, so the last one that came counts": {[]*x509.Certificate{leaf}, knows, leaf},
	} {
		var raw [][]byte
		for _, cert := range tc.sent {
			raw = append(raw, cert.Raw)
		}
		if got := derOf(t, ServerAnchor(raw, tc.roots)); !bytes.Equal(got, tc.want.Raw) {
			found, _ := x509.ParseCertificate(got)
			t.Errorf("%s: it goes on trusting %q, want %q", name, found.Subject.CommonName, tc.want.Subject.CommonName)
		}
	}
	if got := ServerAnchor(nil, empty); got != nil {
		t.Errorf("without a chain it trusts %q", got)
	}

	// An agent that kept the server's own certificate gets something better only from that very server.
	kept := pemEncode("CERTIFICATE", direct.Raw)
	other, _ := signed(t, "server", false, root, rootKey)
	if got := BetterServerAnchor(kept, [][]byte{direct.Raw, root.Raw}, empty); !bytes.Equal(derOf(t, got), root.Raw) {
		t.Errorf("the authority came along and is not taken: %q", got)
	}
	for name, tc := range map[string]struct {
		kept []byte
		raw  [][]byte
	}{
		"the server still sends only itself":  {kept, [][]byte{direct.Raw}},
		"another certificate, same authority": {kept, [][]byte{other.Raw, root.Raw}},
		"it trusts an authority already":      {pemEncode("CERTIFICATE", root.Raw), [][]byte{direct.Raw, root.Raw}},
		"it trusts two certificates":          {append(bytes.Clone(kept), kept...), [][]byte{direct.Raw, root.Raw}},
		"it trusts something unreadable":      {[]byte("x"), [][]byte{direct.Raw, root.Raw}},
		"nothing came":                        {kept, nil},
	} {
		if got := BetterServerAnchor(tc.kept, tc.raw, empty); got != nil {
			t.Errorf("%s: it takes %q", name, got)
		}
	}
}
