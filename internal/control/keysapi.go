// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"errors"
	"net/http"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/license"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

// The per-tenant key / BYOK surface (S-T6, ee-backed): the tenant's security
// settings show its key chain and rotate it (managed re-key or BYOK via an
// S41 secret reference). Hidden (404) when the byok feature is not licensed
// — the keyring simply is not installed. Key MATERIAL never crosses this
// API.

// WithKeyManager attaches the per-tenant keyring's management surface (the
// ee attach seam). nil = the routes answer not_found (hidden-unlicensed).
func (s *Server) WithKeyManager(m tenantcrypto.KeyManager) *Server {
	if m != nil {
		s.keyManager = m
	}
	return s
}

func (s *Server) keysManager() (tenantcrypto.KeyManager, error) {
	if s.keyManager == nil {
		return nil, apierror.NotFound("not found") // hidden-unlicensed
	}
	return s.keyManager, nil
}

func (s *Server) handleKeysStatus(w http.ResponseWriter, r *http.Request) error {
	m, err := s.keysManager()
	if err != nil {
		return err
	}
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	chain, err := m.KeyStatus(r.Context(), tid)
	if err != nil {
		return apierror.Internal("key status failed").Wrap(err)
	}
	if chain == nil {
		chain = []tenantcrypto.KeyInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": chain})
	return nil
}

func (s *Server) handleKeysRotate(w http.ResponseWriter, r *http.Request) error {
	m, err := s.keysManager()
	if err != nil {
		return err
	}
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	var in struct {
		Mode      string `json:"mode"`
		BYOKRef   string `json:"byok_ref"`
		KMSKeyURL string `json:"kms_key_url"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if in.Mode == "" {
		in.Mode = "managed"
	}
	if in.Mode != "managed" && in.Mode != "byok" && in.Mode != "hyok" {
		return apierror.Validation("mode must be managed, byok or hyok")
	}
	if in.Mode == "byok" && in.BYOKRef == "" {
		return apierror.Validation("byok requires byok_ref (a tenant-scoped secret reference allowed by deployment policy)")
	}
	if in.Mode == "hyok" && (in.BYOKRef == "" || in.KMSKeyURL == "") {
		return apierror.Validation("hyok requires kms_key_url (https://host/v1/<mount>/keys/<name>) and byok_ref (the KMS token's tenant-scoped secret reference)")
	}
	if in.Mode != "hyok" && in.KMSKeyURL != "" {
		return apierror.Validation("kms_key_url applies to hyok only")
	}
	kv, err := m.RotateKey(r.Context(), tid, auditActor(r), in.Mode, in.BYOKRef, in.KMSKeyURL)
	if err != nil {
		if errors.Is(err, license.ErrReadOnly) {
			return apierror.Forbidden(err.Error()).WithCode(string(apierror.CodeLicenseReadOnly))
		}
		if errors.Is(err, tenantcrypto.ErrKeyRotationUnavailable) {
			return apierror.Internal("key rotation failed").Wrap(err)
		}
		if errors.Is(err, tenantcrypto.ErrBYOKRefRejected) {
			// AUTHZ-10: a tenant-supplied BYOK reference the deployment policy
			// refused (forbidden scheme, literal material, wrong namespace, or
			// unresolvable). Return ONE fixed message for every such rejection —
			// the specific reason is logged server side only, so this surface is
			// not an existence oracle for the deployment's secret store
			// (docs/guardrails.md G7-1, G7-6). Never echo err.Error() here.
			return apierror.Validation("byok_ref is not an allowed secret reference for this tenant")
		}
		if errors.Is(err, tenantcrypto.ErrHYOKKeyRejected) {
			// FX-48 (F34): one fixed message for a URL outside policy, an
			// unreachable KMS or a key that did not round-trip (G7-1).
			return apierror.Validation("kms_key_url is not an approved, usable KMS key for this tenant")
		}
		// Rotation failures are actionable client problems more often than
		// server faults.
		return apierror.Validation(err.Error())
	}
	writeJSON(w, http.StatusOK, kv)
	return nil
}
