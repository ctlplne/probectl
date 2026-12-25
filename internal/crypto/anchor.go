// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package crypto

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
)

// ServerAnchor chooses, as PEM, by which certificate a client goes on trusting a server whose chain it
// has just accepted, for example by a fingerprint. raw is the chain as the server sent it, its own
// certificate first. That one is the last choice, because it is replaced once a year and nobody then
// tells the client. Better are, in this order:
//
//   - the root that the trust store of this computer leads the chain to: a company's computers know its
//     authority, and a public one changes the certificates below its root as it likes;
//   - the last certificate that the server sent, which is its authority if it sends one.
//
// It never widens the trust: the client trusts one certificate, and that has signed what it accepted.
// roots is the trust store, nil for the one of the computer.
func ServerAnchor(raw [][]byte, roots *x509.CertPool) []byte {
	if len(raw) == 0 {
		return nil
	}
	if root := rootOf(raw, roots); root != nil {
		return pemEncode("CERTIFICATE", root)
	}
	return pemEncode("CERTIFICATE", raw[len(raw)-1])
}

func rootOf(raw [][]byte, roots *x509.CertPool) []byte {
	leaf, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return nil
	}
	between := x509.NewCertPool()
	for _, der := range raw[1:] {
		if cert, err := x509.ParseCertificate(der); err == nil {
			between.AddCert(cert)
		}
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: between})
	if err != nil {
		return nil
	}
	root := chains[0][len(chains[0])-1]
	if !root.IsCA {
		return nil // the certificate itself was put into the trust store
	}
	return root.Raw
}

// BetterServerAnchor is ServerAnchor for a client that kept nothing but the server's own certificate, and
// meets that very certificate again with a chain that leads to an authority. It returns nil when what the
// client has is as good, or when the server shows another certificate than the one it trusts.
func BetterServerAnchor(current []byte, raw [][]byte, roots *x509.CertPool) []byte {
	kept := onlyCertificate(current)
	if kept == nil || kept.IsCA || len(raw) == 0 || !bytes.Equal(kept.Raw, raw[0]) {
		return nil
	}
	better := ServerAnchor(raw, roots)
	if found := onlyCertificate(better); found == nil || !found.IsCA {
		return nil
	}
	return better
}

// onlyCertificate reads PEM that holds one certificate and nothing else; it is nil for anything else.
func onlyCertificate(data []byte) *x509.Certificate {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}
