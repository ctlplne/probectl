// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/ctlplne/probectl/internal/testsupport"
)

func TestKubernetesPodTokenProvesOnlyItsOwnClusterAndPurpose(t *testing.T) {
	const issuer = testsupport.KubernetesIssuer
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	cluster, stranger := testsupport.NewPodIssuer(t), testsupport.NewPodIssuer(t)
	mint := func(from testsupport.PodIssuer, change func(map[string]any)) string {
		return from.Token(t, "probectl", "agent-x7k2", "0f0e", now, change)
	}
	good := mint(cluster, nil)
	pod, err := VerifyKubernetesPodToken(t.Context(), issuer, cluster.JWKS, good, now)
	if err != nil || pod != (KubernetesPod{Namespace: "probectl", Name: "agent-x7k2", UID: "0f0e"}) {
		t.Fatalf("a projected token of this cluster: %+v, %v", pod, err)
	}

	parts := strings.Split(good, ".")
	unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + "."
	edited := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(strings.ReplaceAll(func() string {
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		return string(raw)
	}(), "0f0e", "ffff"))) + "." + parts[2]
	for name, token := range map[string]string{
		"another cluster with the same issuer name": mint(stranger, nil),
		"no signature":            unsigned,
		"an edited Pod":           edited,
		"another issuer":          mint(cluster, func(c map[string]any) { c["iss"] = "https://elsewhere" }),
		"for the API server":      mint(cluster, func(c map[string]any) { c["aud"] = []string{issuer} }),
		"expired":                 mint(cluster, func(c map[string]any) { c["exp"] = now.Add(-time.Second).Unix() }),
		"no expiry":               mint(cluster, func(c map[string]any) { delete(c, "exp") }),
		"not bound to a Pod":      mint(cluster, func(c map[string]any) { c["kubernetes.io"] = map[string]any{"namespace": "probectl"} }),
		"empty":                   "",
		"longer than any token":   strings.Repeat("a", maxKubernetesTokenBytes+1),
		"something else entirely": "not.a.token",
	} {
		if pod, err := VerifyKubernetesPodToken(t.Context(), issuer, cluster.JWKS, token, now); !errors.Is(err, ErrKubernetesPodToken) {
			t.Errorf("%s: accepted as %+v, %v", name, pod, err)
		}
	}

	private, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{cluster.Private}})
	if err != nil {
		t.Fatal(err)
	}
	for name, jwks := range map[string][]byte{
		"none": nil, "empty set": []byte(`{"keys":[]}`), "not JSON": []byte(`keys`), "a private key": private,
		"too large": []byte(`{"keys":[` + strings.Repeat(" ", maxKubernetesJWKSBytes) + `]}`),
	} {
		if ValidKubernetesJWKS(jwks) {
			t.Errorf("key set %q was accepted", name)
		}
		if _, err := VerifyKubernetesPodToken(t.Context(), issuer, jwks, good, now); !errors.Is(err, ErrKubernetesPodToken) {
			t.Errorf("key set %q verified a token: %v", name, err)
		}
	}
	if !ValidKubernetesJWKS(cluster.JWKS) {
		t.Error("the cluster's own key set was refused")
	}
}
