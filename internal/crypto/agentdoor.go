// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"time"
)

// agentDoorTTL is how long such a certificate is valid. It is made anew in memory, so nobody renews a file.
const agentDoorTTL = 7 * 24 * time.Hour

// AgentDoorName is the name under which a control plane shows its agents a certificate that has nothing to do
// with the one that browsers see. The authority that issued the agents' own identities issues it, and every
// agent has the certificate of that authority. So an agent still knows its server after the server changed
// from its own certificate to a company's, or a company to another authority (DPR-1351).
//
// An agent asks for it only when it does not trust the certificate that everybody gets. The name is never
// looked up anywhere.
const AgentDoorName = "agents.probectl.internal"

// AgentRootName is what the authority of the agents' identities calls itself.
const AgentRootName = "probectl agent root"

// AgentDoorSource issues the certificate that a listener shows under AgentDoorName.
type AgentDoorSource interface {
	DoorCertificate() (*tls.Certificate, error)
}

// AddAgentDoor lets a listener answer to AgentDoorName with the certificate from source. As long as source
// has none, whoever asks for it gets the certificate that everybody gets.
func AddAgentDoor(cfg *tls.Config, source func() (*tls.Certificate, error)) {
	first := cfg.GetCertificate
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if strings.EqualFold(hello.ServerName, AgentDoorName) {
			if cert, err := source(); err == nil && cert != nil {
				return cert, nil
			}
		}
		return first(hello)
	}
}

// ThroughAgentDoor is cfg for the same server by its other certificate, which agentCA has to have signed. It is for
// identities that probectl issued. An authority from outside may sign a certificate with that name for anybody.
func ThroughAgentDoor(cfg *tls.Config, agentCA []byte) (*tls.Config, error) {
	pool, err := CertPoolFromPEM(agentCA)
	if err != nil {
		return nil, err
	}
	if !namesAuthority(agentCA, AgentRootName) {
		return nil, errors.New("crypto: another authority than probectl's own issued this identity")
	}
	door := cfg.Clone()
	door.ServerName, door.RootCAs, door.InsecureSkipVerify = AgentDoorName, pool, false
	return door, nil
}

func namesAuthority(bundle []byte, name string) bool {
	for block, rest := pem.Decode(bundle); block != nil; block, rest = pem.Decode(rest) {
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil && cert.IsCA && cert.Subject.CommonName == name {
			return true
		}
	}
	return false
}

// ServerNotTrusted says whether a connection ended because the client does not trust the certificate that the
// server showed.
func ServerNotTrusted(err error) bool {
	var refused *tls.CertificateVerificationError
	return errors.As(err, &refused)
}

// AgentDoorCertificate issues the certificate for AgentDoorName, with the chain that leads to the authority.
func (ca *CA) AgentDoorCertificate() (*tls.Certificate, error) {
	certPEM, keyPEM, err := ca.IssueServerCert("probectl control plane", []string{AgentDoorName}, agentDoorTTL)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(append(certPEM, ca.CertPEM()...), keyPEM)
	if err != nil {
		return nil, err
	}
	return &pair, nil
}
