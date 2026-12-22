// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package testsupport

import (
	stdcrypto "crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/ctlplne/probectl/internal/crypto"
)

// KubernetesIssuer is what every cluster calls itself by default. Two clusters
// share the name and differ only in their keys.
const KubernetesIssuer = "https://kubernetes.default.svc.cluster.local"

// PodIssuer stands in for one cluster's API server: the public keys it
// publishes, and the tokens it projects into Pods.
type PodIssuer struct {
	JWKS    []byte
	Private jose.JSONWebKey
	signer  jose.Signer
}

// NewPodIssuer makes a cluster with keys of its own.
func NewPodIssuer(t testing.TB) PodIssuer {
	t.Helper()
	raw, err := crypto.GenerateRSAKeyPEM(2048)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	private := jose.JSONWebKey{Key: key, KeyID: "cluster", Use: "sig", Algorithm: "RS256"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: private}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	public := jose.JSONWebKey{Key: key.(stdcrypto.Signer).Public(), KeyID: "cluster", Use: "sig", Algorithm: "RS256"}
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public}})
	if err != nil {
		t.Fatal(err)
	}
	return PodIssuer{JWKS: jwks, Private: private, signer: signer}
}

// Token signs a Pod's projected token as Kubernetes writes it, for the audience
// probectl-rollout and ten minutes from now, after change has edited the claims.
func (p PodIssuer) Token(t testing.TB, namespace, name, uid string, now time.Time, change func(map[string]any)) string {
	t.Helper()
	claims := map[string]any{"iss": KubernetesIssuer, "aud": []string{"probectl-rollout"}, "sub": "system:serviceaccount:" + namespace + ":agent",
		"iat": now.Add(-time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(9 * time.Minute).Unix(),
		"kubernetes.io": map[string]any{"namespace": namespace, "pod": map[string]any{"name": name, "uid": uid},
			"serviceaccount": map[string]any{"name": "agent", "uid": "0a0b"}}}
	if change != nil {
		change(claims)
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := p.signer.Sign(raw)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}
