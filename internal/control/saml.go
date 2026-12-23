// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/crewjam/saml"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// SAML 2.0 sign-in (blind test G2). A tenant admin pastes the IdP's metadata;
// sign-in is SP-initiated from /auth/saml/{tenant}/login and comes back to
// /auth/saml/{tenant}/acs. The tenant is in the path and the service
// provider is per tenant, so an assertion for one tenant is addressed to a
// different audience and refused at every other tenant. The verified
// identity then takes the same binding, provisioning, audit and session path
// as OIDC (finishSSOLogin).

const (
	samlRequestCookie = "probectl_saml_request"
	samlRequestTTL    = 5 * time.Minute
)

type samlSettingsRequest struct {
	IDPMetadataXML string `json:"idp_metadata_xml"`
	EmailAttribute string `json:"email_attribute"`
	NameAttribute  string `json:"name_attribute"`
	Enabled        *bool  `json:"enabled"`
	// BaseURL is the address people sign in at. Where the operator set
	// PROBECTL_SAML_BASE_URL it can only be left out or the same.
	BaseURL string `json:"base_url"`
}

type samlSettingsResponse struct {
	Configured     bool       `json:"configured"`
	Enabled        bool       `json:"enabled"`
	IDPEntityID    string     `json:"idp_entity_id"`
	IDPMetadataXML string     `json:"idp_metadata_xml"`
	EmailAttribute string     `json:"email_attribute"`
	NameAttribute  string     `json:"name_attribute"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
	// BaseURL is the address people sign in at, empty until somebody gives it, and
	// BaseURLFixed that the operator or the tenant's own domain decides it. Every
	// address below is BaseURL, then SPPath.
	BaseURL      string `json:"base_url,omitempty"`
	BaseURLFixed bool   `json:"base_url_fixed"`
	SPPath       string `json:"sp_path"`
	// What the IdP admin registers for this tenant, on this host.
	SPEntityID  string `json:"sp_entity_id,omitempty"`
	ACSURL      string `json:"acs_url,omitempty"`
	LoginURL    string `json:"login_url,omitempty"`
	Unavailable string `json:"unavailable,omitempty"`
}

// samlEndpoints are a tenant's service provider URLs: on the tenant's own
// brand host when the request came in there, otherwise on
// PROBECTL_SAML_BASE_URL, otherwise at the address that the tenant's admin gave.
// A request Host is never trusted otherwise.
type samlEndpoints struct {
	base            string
	fixed           bool // by the operator or the tenant's own domain
	entityID, login string
	acs             url.URL
}

func samlPath(tenant string) string { return "/auth/saml/" + tenant }

func (s *Server) samlEndpointsFor(r *http.Request, tenant string, settings *store.TenantSAML) (samlEndpoints, error) {
	mapped, err := s.brandLoginTenant(r)
	if err != nil {
		return samlEndpoints{}, err
	}
	out := samlEndpoints{fixed: true}
	switch {
	case mapped != "" && mapped != tenant:
		return samlEndpoints{}, apierror.NotFound("sign-in tenant unavailable on this host")
	case mapped != "":
		out.base = "https://" + r.Host
	case s.cfg != nil && s.cfg.SAMLBaseURL != "":
		out.base = s.cfg.SAMLBaseURL
	case settings != nil && settings.BaseURL != "":
		out.base, out.fixed = settings.BaseURL, false
	default:
		return samlEndpoints{}, apierror.Unavailable("SAML sign-in needs the address that people sign in at: save it with the tenant's SAML settings, or set PROBECTL_SAML_BASE_URL")
	}
	prefix := out.base + samlPath(tenant)
	acs, err := url.Parse(prefix + "/acs")
	if err != nil {
		return samlEndpoints{}, err
	}
	out.entityID, out.login, out.acs = prefix+"/metadata", prefix+"/login", *acs
	return out, nil
}

func (s *Server) loadTenantSAML(ctx context.Context, tenant string) (*store.TenantSAML, error) {
	var settings *store.TenantSAML
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		settings, err = (store.TenantSAMLs{}).Get(ctx, sc)
		return err
	})
	return settings, err
}

// samlReplayCache records accepted assertions in the tenant's
// saml_assertion_uses so every replica refuses a second use.
type samlReplayCache struct {
	ctx    context.Context
	server *Server
	tenant string
}

func (c samlReplayCache) Consume(assertionID string, expiresAt time.Time) error {
	err := tenancy.InTenant(tenancy.WithTenant(c.ctx, tenancy.ID(c.tenant)), c.server.pool, func(ctx context.Context, sc tenancy.Scope) error {
		return (store.TenantSAMLs{}).ConsumeSAMLAssertion(ctx, sc, assertionID, expiresAt)
	})
	if errors.Is(err, store.ErrSAMLAssertionUsed) {
		return saml.ErrAssertionReplayed
	}
	return err
}

// tenantSAMLProvider is the tenant's service provider, when SAML is enabled.
func (s *Server) tenantSAMLProvider(r *http.Request, tenant string) (*auth.SAMLServiceProvider, error) {
	if s.pool == nil {
		return nil, apierror.NotFound("SAML sign-in is not available")
	}
	settings, err := s.loadTenantSAML(r.Context(), tenant)
	if err != nil {
		if de, ok := apierror.As(err); ok && de.Kind == apierror.KindNotFound {
			return nil, apierror.NotFound("SAML sign-in is not configured for this tenant")
		}
		return nil, err
	}
	if !settings.Enabled {
		return nil, apierror.NotFound("SAML sign-in is not configured for this tenant")
	}
	ep, err := s.samlEndpointsFor(r, tenant, settings)
	if err != nil {
		return nil, err
	}
	return auth.NewSAMLServiceProvider(auth.SAMLConfig{
		EntityID: ep.entityID, ACSURL: ep.acs, IDPMetadataXML: []byte(settings.IDPMetadataXML),
		EmailAttribute: settings.EmailAttribute, NameAttribute: settings.NameAttribute,
		ReplayCache: samlReplayCache{ctx: r.Context(), server: s, tenant: tenant},
	})
}

// samlLoginFor reports where /auth/login should send a tenant that signs in
// with SAML; "" means the tenant uses OIDC.
func (s *Server) samlLoginFor(ctx context.Context, tenant string) (string, error) {
	if s.pool == nil {
		return "", nil
	}
	settings, err := s.loadTenantSAML(ctx, tenant)
	if err != nil {
		if de, ok := apierror.As(err); ok && de.Kind == apierror.KindNotFound {
			return "", nil
		}
		return "", err
	}
	if !settings.Enabled {
		return "", nil
	}
	return samlPath(tenant) + "/login", nil
}

func samlTenantParam(r *http.Request) (string, error) {
	tenant := r.PathValue("tenant")
	if !uuidRe.MatchString(tenant) {
		return "", apierror.BadRequest("tenant must be a tenant UUID")
	}
	return strings.ToLower(tenant), nil
}

func (s *Server) setSAMLRequestCookie(w http.ResponseWriter, tenant, value string) {
	// SameSite=None: the IdP posts the response back from its own site. The
	// cookie holds only the request ID this browser must be answering.
	http.SetCookie(w, &http.Cookie{
		Name: samlRequestCookie, Value: value, Path: "/auth/saml/" + tenant + "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode,
		Expires: time.Now().Add(samlRequestTTL), MaxAge: int(samlRequestTTL.Seconds()),
	})
}

func (s *Server) clearSAMLRequestCookie(w http.ResponseWriter, tenant string) {
	http.SetCookie(w, &http.Cookie{
		Name: samlRequestCookie, Value: "", Path: "/auth/saml/" + tenant + "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode, MaxAge: -1,
	})
}

// handleSAMLLogin starts SP-initiated sign-in for a tenant.
func (s *Server) handleSAMLLogin(w http.ResponseWriter, r *http.Request) error {
	tenant, err := samlTenantParam(r)
	if err != nil {
		return err
	}
	if err := s.checkTenantLifecycle(r, tenant); err != nil {
		return err
	}
	sp, err := s.tenantSAMLProvider(r, tenant)
	if err != nil {
		return err
	}
	if err := s.dropDeadSession(w, r); err != nil {
		return err
	}
	redirect, requestID, err := sp.AuthnRequest("")
	if err != nil {
		return apierror.Internal("could not start SAML sign-in").Wrap(err)
	}
	s.setSAMLRequestCookie(w, tenant, requestID)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, redirect.String(), http.StatusFound)
	return nil
}

// handleSAMLACS completes sign-in from the IdP's signed assertion.
func (s *Server) handleSAMLACS(w http.ResponseWriter, r *http.Request) error {
	tenant, err := samlTenantParam(r)
	if err != nil {
		return err
	}
	r.Body = http.MaxBytesReader(w, r.Body, auth.MaxSAMLResponseBytes+(16<<10))
	if err := r.ParseForm(); err != nil {
		return apierror.BadRequest("SAML response is not a form post")
	}
	requestID := ""
	if c, err := r.Cookie(samlRequestCookie); err == nil {
		requestID = c.Value
	}
	// The request ID is single-use whatever happens next.
	s.clearSAMLRequestCookie(w, tenant)
	if err := s.checkTenantLifecycle(r, tenant); err != nil {
		return err
	}
	mapped, err := s.brandLoginTenant(r)
	if err != nil {
		return err
	}
	sp, err := s.tenantSAMLProvider(r, tenant)
	if err != nil {
		return err
	}
	ident, err := sp.ParseResponse(r.PostForm.Get("SAMLResponse"), requestID)
	if err != nil {
		s.log.Warn("saml response refused", "tenant_id", tenant, "error", err)
		s.recordAuthFailure(r, tenant, "", "saml_response_refused")
		var policy *auth.SAMLPolicyError
		if errors.As(err, &policy) {
			return apierror.Unauthorized("SAML sign-in refused: " + policy.Error())
		}
		return apierror.Unauthorized("SAML sign-in refused; the control-plane log has the reason")
	}
	// The IdP is this tenant's own, chosen by its admin, so a first-time user
	// may be created (AUTHZ-06 allows JIT for a tenant-owned IdP).
	if err := s.finishSSOLogin(w, r, tenancy.ID(tenant), mapped, ident, true); err != nil {
		return err
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
	return nil
}

// handleSAMLMetadata serves the tenant's service provider metadata for the
// IdP admin; where the operator or a brand host decides the address, it works
// before any IdP is configured.
func (s *Server) handleSAMLMetadata(w http.ResponseWriter, r *http.Request) error {
	tenant, err := samlTenantParam(r)
	if err != nil {
		return err
	}
	var settings *store.TenantSAML
	if s.pool != nil && (s.cfg == nil || s.cfg.SAMLBaseURL == "") {
		settings, err = s.loadTenantSAML(r.Context(), tenant)
		if de, ok := apierror.As(err); err != nil && (!ok || de.Kind != apierror.KindNotFound) {
			return err
		}
	}
	ep, err := s.samlEndpointsFor(r, tenant, settings)
	if err != nil {
		return err
	}
	md, err := auth.SAMLServiceProviderMetadata(ep.entityID, ep.acs)
	if err != nil {
		return apierror.Internal("could not build SAML metadata").Wrap(err)
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(md)
	return nil
}

func (s *Server) samlSettingsResponse(r *http.Request, tenant string, settings *store.TenantSAML) samlSettingsResponse {
	out := samlSettingsResponse{SPPath: samlPath(tenant)}
	if settings != nil {
		updated := settings.UpdatedAt
		out = samlSettingsResponse{
			Configured: true, Enabled: settings.Enabled, IDPEntityID: settings.IDPEntityID,
			IDPMetadataXML: settings.IDPMetadataXML, EmailAttribute: settings.EmailAttribute,
			NameAttribute: settings.NameAttribute, UpdatedAt: &updated, SPPath: out.SPPath,
		}
	}
	ep, err := s.samlEndpointsFor(r, tenant, settings)
	if err != nil {
		if de, ok := apierror.As(err); ok {
			out.Unavailable = de.Message
		}
		return out
	}
	out.BaseURL, out.BaseURLFixed = ep.base, ep.fixed
	out.SPEntityID, out.ACSURL, out.LoginURL = ep.entityID, ep.acs.String(), ep.login
	return out
}

func (s *Server) handleGetSAMLSettings(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.NotFound("identity settings not available")
	}
	tenant, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	var settings *store.TenantSAML
	err = s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		settings, err = (store.TenantSAMLs{}).Get(ctx, sc)
		return err
	})
	if de, ok := apierror.As(err); ok && de.Kind == apierror.KindNotFound {
		settings, err = nil, nil
	}
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, s.samlSettingsResponse(r, tenant, settings))
	return nil
}

func (s *Server) handlePutSAMLSettings(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.NotFound("identity settings not available")
	}
	tenant, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	var in samlSettingsRequest
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	in.IDPMetadataXML = strings.TrimSpace(in.IDPMetadataXML)
	in.EmailAttribute = strings.TrimSpace(in.EmailAttribute)
	in.NameAttribute = strings.TrimSpace(in.NameAttribute)
	if len(in.EmailAttribute) > 256 || len(in.NameAttribute) > 256 {
		return apierror.Validation("attribute names are at most 256 characters")
	}
	in.BaseURL = strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	if in.BaseURL != "" && (len(in.BaseURL) > 512 || !config.HTTPSOrigin(in.BaseURL)) {
		return apierror.Validation("base_url is the HTTPS address that people sign in at, such as https://probectl.example.com, without a path")
	}
	if s.cfg != nil && s.cfg.SAMLBaseURL != "" && in.BaseURL != "" && in.BaseURL != s.cfg.SAMLBaseURL {
		return apierror.Validation("the operator decides the address that people sign in at: " + s.cfg.SAMLBaseURL)
	}
	idp, err := auth.ParseIDPMetadata([]byte(in.IDPMetadataXML))
	if err != nil {
		return apierror.Validation(err.Error())
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	var settings *store.TenantSAML
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		settings, err = (store.TenantSAMLs{}).Put(ctx, sc, store.TenantSAMLInput{
			IDPMetadataXML: in.IDPMetadataXML, IDPEntityID: idp.EntityID,
			EmailAttribute: in.EmailAttribute, NameAttribute: in.NameAttribute, Enabled: enabled, BaseURL: in.BaseURL,
		})
		if err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "identity.saml_update", sc.Tenant.String(), map[string]any{
			"idp_entity_id": idp.EntityID, "enabled": enabled, "base_url": in.BaseURL,
		})
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, s.samlSettingsResponse(r, tenant, settings))
	return nil
}

func (s *Server) handleDeleteSAMLSettings(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.NotFound("identity settings not available")
	}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if err := (store.TenantSAMLs{}).Delete(ctx, sc); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "identity.saml_delete", sc.Tenant.String(), nil)
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
