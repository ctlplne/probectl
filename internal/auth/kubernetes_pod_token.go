// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package auth

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
)

// KubernetesRolloutAudience is what a Pod's projected token must have been
// issued for. A token meant for the API server, or for another service, proves
// nothing here.
const KubernetesRolloutAudience = "probectl-rollout"

const (
	maxKubernetesJWKSBytes  = 64 << 10
	maxKubernetesTokenBytes = 16 << 10
	maxKubernetesKeys       = 32
)

// ErrKubernetesPodToken is every reason a token does not prove a Pod.
var ErrKubernetesPodToken = errors.New("auth: the token does not prove a Pod of this cluster")

// KubernetesPod is the Pod a projected service-account token was issued to.
type KubernetesPod struct{ Namespace, Name, UID string }

// ValidKubernetesJWKS reports whether raw is a usable set of public keys.
func ValidKubernetesJWKS(raw []byte) bool {
	_, err := kubernetesKeySet(raw)
	return err == nil
}

func kubernetesKeySet(raw []byte) (*oidc.StaticKeySet, error) {
	var set jose.JSONWebKeySet
	if len(raw) > maxKubernetesJWKSBytes || json.Unmarshal(raw, &set) != nil || len(set.Keys) == 0 || len(set.Keys) > maxKubernetesKeys {
		return nil, ErrKubernetesPodToken
	}
	keys := &oidc.StaticKeySet{}
	for _, key := range set.Keys {
		if !key.Valid() || !key.IsPublic() {
			return nil, ErrKubernetesPodToken
		}
		keys.PublicKeys = append(keys.PublicKeys, key.Key)
	}
	return keys, nil
}

// VerifyKubernetesPodToken checks a projected token offline against one
// cluster's issuer and public keys: signature, issuer, audience and lifetime. It
// never calls the cluster, so it cannot know that the Pod has gone since; the
// caller compares the Pod with the cluster's own latest list.
func VerifyKubernetesPodToken(ctx context.Context, issuer string, jwks []byte, token string, now time.Time) (KubernetesPod, error) {
	if issuer == "" || token == "" || len(token) > maxKubernetesTokenBytes {
		return KubernetesPod{}, ErrKubernetesPodToken
	}
	keys, err := kubernetesKeySet(jwks)
	if err != nil {
		return KubernetesPod{}, err
	}
	verified, err := oidc.NewVerifier(issuer, keys, &oidc.Config{
		ClientID: KubernetesRolloutAudience, Now: func() time.Time { return now },
		SupportedSigningAlgs: []string{oidc.RS256, oidc.RS384, oidc.RS512, oidc.ES256, oidc.ES384, oidc.ES512},
	}).Verify(ctx, token)
	if err != nil {
		return KubernetesPod{}, ErrKubernetesPodToken
	}
	var claims struct {
		Kubernetes struct {
			Namespace string `json:"namespace"`
			Pod       struct {
				Name string `json:"name"`
				UID  string `json:"uid"`
			} `json:"pod"`
		} `json:"kubernetes.io"`
	}
	if err := verified.Claims(&claims); err != nil || claims.Kubernetes.Pod.UID == "" || claims.Kubernetes.Pod.Name == "" || claims.Kubernetes.Namespace == "" {
		return KubernetesPod{}, ErrKubernetesPodToken
	}
	return KubernetesPod{Namespace: claims.Kubernetes.Namespace, Name: claims.Kubernetes.Pod.Name, UID: claims.Kubernetes.Pod.UID}, nil
}
