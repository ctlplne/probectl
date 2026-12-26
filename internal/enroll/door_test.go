// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package enroll

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// Agents that do not trust the web certificate ask for this one, and know its issuer from their own identity (DPR-1351).
func TestTheAgentsOwnCertificateFollowsTheirAuthority(t *testing.T) {
	root, err := crypto.GenerateRootCA(crypto.AgentRootName, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	intermediate := func() *crypto.CA {
		t.Helper()
		ca, err := root.IssueIntermediate("agents, issuing", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return ca
	}
	clock := time.Now()
	s := &Service{ca: intermediate(), rootPEM: root.CertPEM(), now: func() time.Time { return clock }}
	serial := func() string {
		t.Helper()
		pair, err := s.DoorCertificate()
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		roots, err := crypto.CertPoolFromPEM(root.CertPEM()) // an agent may know the root alone, after the intermediate changed
		if err != nil {
			t.Fatal(err)
		}
		between := x509.NewCertPool()
		for _, der := range pair.Certificate[1:] {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			between.AddCert(cert)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: between, DNSName: crypto.AgentDoorName}); err != nil {
			t.Fatalf("an agent does not trust it: %v", err)
		}
		return leaf.SerialNumber.String()
	}
	first := serial()
	clock = clock.Add(23 * time.Hour)
	if serial() != first {
		t.Error("it was made anew within a day")
	}
	clock = clock.Add(2 * time.Hour)
	second := serial()
	if second == first {
		t.Error("it is not made anew each day, and ends one day")
	}
	s.ca = intermediate() // agent-ca renew
	if serial() == second {
		t.Error("the authority changed, and the certificate did not")
	}
}
