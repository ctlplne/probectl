// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// RBAC permission keys (mirror migrations 0003 + 0013). Routes declare the key a
// caller must hold; the seeded admin/editor/viewer roles grant them.
const (
	permTestRead            = "test.read"
	permTestWrite           = "test.write"
	permTestAllowPrivate    = "test.allow_private"
	permTestInsecureTLS     = "test.insecure_tls"
	permTenantRead          = "tenant.read"
	permAgentRead           = "agent.read"
	permAgentWrite          = "agent.write"
	permNMSImportRead       = "nms.import.read"
	permNMSImportWrite      = "nms.import.write"
	permTagsRead            = "tags.read"
	permTagsWrite           = "tags.write"
	permAlertRead           = "alert.read"
	permAlertWrite          = "alert.write"
	permIncidentRead        = "incident.read"
	permIncidentWrite       = "incident.write"
	permOrgRead             = "org.read"
	permOrgWrite            = "org.write"
	permChangeRead          = "change.read"
	permFlowRead            = "flow.read"
	permFlowFiltersWrite    = "flow.filters.write"
	permFlowViewsWrite      = "flow.views.write"
	permFlowAgreementsRead  = "flow.agreements.read"
	permFlowAgreementsWrite = "flow.agreements.write"
	permMetricsRead         = "metrics.read"
	permMetricsWrite        = "metrics.write"
	permCMDBRead            = "cmdb.read"
	permThreatRead          = "threat.read"
	permAuditRead           = "audit.read"
	permIRInvestigate       = "ir.investigate"
	permAIQuery             = "ai.query"
	permDirectoryRead       = "directory.read"
	permDirectoryWrite      = "directory.write"
	permLifecycleExp        = "lifecycle.export"
	permLifecycleErase      = "lifecycle.erase"
	permSecurityKeys        = "security.keys"
	permFairnessRead        = "fairness.read"
	permGovernanceRead      = "governance.read"  // AUD-12: read the tenant's own governance policy
	permGovernanceWrite     = "governance.write" // AUD-12: update the tenant's own governance policy (incl ai_remote_egress)
	permDiagnosticsRead     = "diagnostics.read"
	permRemediationPropose  = "remediation.propose"
	permRemediationApprove  = "remediation.approve"
)

// allPermissionKeys is the full catalog — granted to the dev-mode principal so
// local/dev (and the existing /v1 integration tests) run without a real IdP.
var allPermissionKeys = []string{
	permTestRead, permTestWrite, permTestAllowPrivate, permTestInsecureTLS,
	permTenantRead,
	permAgentRead, permAgentWrite,
	permNMSImportRead, permNMSImportWrite,
	permTagsRead, permTagsWrite,
	permAlertRead, permAlertWrite,
	permIncidentRead, permIncidentWrite,
	permOrgRead, permOrgWrite,
	permChangeRead,
	permFlowRead, permFlowFiltersWrite, permFlowViewsWrite, permFlowAgreementsRead, permFlowAgreementsWrite,
	permMetricsWrite, permCMDBRead, permThreatRead,
	permDirectoryRead, permDirectoryWrite,
	permLifecycleExp, permLifecycleErase,
	permSecurityKeys,
	permFairnessRead,
	permGovernanceRead, permGovernanceWrite,
	permDiagnosticsRead,
	permRemediationPropose, permRemediationApprove,
	permDeviceDiscoveryCollect, permFlowSendersCollect,
	permAuditRead,
	permIRInvestigate,
	permAIQuery,
	ai.PermMetricsRead, ai.PermEventsRead, ai.PermEntitiesRead, ai.PermTopologyRead,
}

// OAuth transient cookies: a short-lived state (CSRF) + the tenant being logged
// into, so the callback can pick the right per-tenant provider.
const (
	oauthStateCookie  = "probectl_oauth_state"
	oauthNonceCookie  = "probectl_oauth_nonce"
	oauthPKCECookie   = "probectl_oauth_pkce"
	oauthTenantCookie = "probectl_oauth_tenant"
	oauthBrandCookie  = "probectl_oauth_brand_tenant"
	oauthCookieTTL    = 10 * time.Minute
)

// permLoader implements auth.PermissionLoader over the RBAC store. It enforces
// the tenant boundary (RLS) when computing a user's effective permissions.
type permLoader struct{ pool *pgxpool.Pool }

func (l permLoader) ForUser(ctx context.Context, tenantID, userID string) ([]auth.PermissionGrant, error) {
	var grants []auth.PermissionGrant
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), l.pool, func(ctx context.Context, sc tenancy.Scope) error {
		g, err := store.Permissions{}.ForSubject(ctx, sc, "user", userID)
		grants = g
		return err
	})
	return grants, err
}

type tenantIDPSource interface {
	Get(context.Context, string) (*store.TenantIDP, error)
}

type cachedOIDCProvider struct {
	version  string
	provider auth.Provider
}

// oidcFactory resolves a tenant-scoped database override first and falls back
// to the deployment environment IdP only when the override is absent or
// explicitly disabled. A malformed/unreadable PRESENT override fails closed:
// it never silently authenticates the tenant against a different IdP.
type oidcFactory struct {
	cfg   *config.Config
	idps  tenantIDPSource
	build func(context.Context, auth.OIDCConfig) (auth.Provider, error)
	mu    sync.Mutex
	cache map[string]cachedOIDCProvider
}

func newOIDCFactory(cfg *config.Config, pool *pgxpool.Pool) *oidcFactory {
	f := &oidcFactory{cfg: cfg, build: auth.NewOIDCProvider, cache: map[string]cachedOIDCProvider{}}
	if pool != nil {
		f.idps = store.NewTenantIDPs(pool)
	}
	return f
}

func (f *oidcFactory) For(ctx context.Context, tenantID string) (auth.Provider, error) {
	return f.forHost(ctx, tenantID, "")
}

func (f *oidcFactory) forHost(ctx context.Context, tenantID, customerHost string) (auth.Provider, error) {
	cfg, source, err := f.resolveConfig(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if customerHost != "" && !customerCallbackMatches(cfg.RedirectURL, customerHost) {
		return nil, apierror.Unavailable("tenant SSO callback must use this customer host")
	}
	version := oidcConfigFingerprint(source, cfg)
	f.mu.Lock()
	if cached, ok := f.cache[tenantID]; ok && cached.version == version {
		f.mu.Unlock()
		return cached.provider, nil
	}
	f.mu.Unlock()

	// Discovery performs verified outbound HTTPS and can be slow. Do not hold
	// the cache mutex across it; a concurrent duplicate build is harmless.
	p, err := f.build(ctx, cfg)
	if err != nil {
		return nil, apierror.Unavailable("tenant SSO provider is unavailable").Wrap(err)
	}
	f.mu.Lock()
	if cached, ok := f.cache[tenantID]; ok && cached.version == version {
		f.mu.Unlock()
		return cached.provider, nil
	}
	f.cache[tenantID] = cachedOIDCProvider{version: version, provider: p}
	f.mu.Unlock()
	return p, nil
}

// SourceFor reports whether a tenant's login resolves to its OWN IdP ("tenant")
// or the deployment/environment fallback ("environment"). handleCallback uses it
// to decide JIT-provisioning eligibility (AUTHZ-06): a deployment-IdP identity
// must not auto-join a tenant that has no IdP of its own.
func (f *oidcFactory) SourceFor(ctx context.Context, tenantID string) (string, error) {
	_, source, err := f.resolveConfig(ctx, tenantID)
	return source, err
}

func (f *oidcFactory) resolveConfig(ctx context.Context, tenantID string) (auth.OIDCConfig, string, error) {
	if f.idps != nil {
		settings, err := f.idps.Get(ctx, tenantID)
		switch {
		case err == nil && settings.Enabled:
			cfg := auth.OIDCConfig{
				Issuer: settings.Issuer, ClientID: settings.ClientID,
				ClientSecret: settings.ClientSecret, RedirectURL: settings.RedirectURL,
				Scopes: append([]string(nil), settings.Scopes...),
			}
			if err := validateOIDCConfig(cfg); err != nil {
				return auth.OIDCConfig{}, "", apierror.Unavailable("tenant SSO configuration is invalid").Wrap(err)
			}
			return cfg, "tenant", nil
		case err == nil: // an explicitly disabled override deliberately uses env fallback
		case errors.Is(err, store.ErrTenantIDPNotFound):
		default:
			return auth.OIDCConfig{}, "", apierror.Unavailable("tenant SSO configuration is unavailable").Wrap(err)
		}
	}

	cfg := auth.OIDCConfig{
		Issuer:       f.cfg.OIDCIssuer,
		ClientID:     f.cfg.OIDCClientID,
		ClientSecret: f.cfg.OIDCClientSecret,
		RedirectURL:  f.cfg.OIDCRedirectURL,
	}
	if cfg.Issuer == "" && cfg.ClientID == "" && cfg.ClientSecret == "" && cfg.RedirectURL == "" {
		return auth.OIDCConfig{}, "", apierror.Unavailable("SSO is not configured")
	}
	if err := validateOIDCConfig(cfg); err != nil {
		return auth.OIDCConfig{}, "", apierror.Unavailable("deployment SSO configuration is invalid").Wrap(err)
	}
	// The deployment IdP is the operator's own configuration, so it may live on
	// the operator's network and behind its CA (a tenant issuer above keeps the
	// SSRF-guarded client: it is tenant input).
	client, err := auth.DeploymentIDPClient(f.cfg.OIDCCAFile, f.cfg.OIDCIssuer, f.cfg.OIDCConnectAddr)
	if err != nil {
		return auth.OIDCConfig{}, "", apierror.Unavailable("deployment SSO configuration is invalid").Wrap(err)
	}
	cfg.HTTPClient = client
	return cfg, "environment", nil
}

func oidcConfigFingerprint(source string, cfg auth.OIDCConfig) string {
	material := strings.Join([]string{source, cfg.Issuer, cfg.ClientID, cfg.ClientSecret,
		cfg.RedirectURL, strings.Join(cfg.Scopes, "\x00")}, "\x01")
	return hex.EncodeToString(crypto.Hash([]byte(material)))
}

func validateOIDCConfig(cfg auth.OIDCConfig) error {
	if strings.TrimSpace(cfg.ClientID) == "" {
		return errors.New("OIDC client_id is required")
	}
	if strings.TrimSpace(cfg.ClientSecret) == "" {
		return errors.New("OIDC client_secret is required")
	}
	if err := validateOIDCHTTPSURL("issuer", cfg.Issuer); err != nil {
		return err
	}
	if err := validateOIDCHTTPSURL("redirect_url", cfg.RedirectURL); err != nil {
		return err
	}
	if len(cfg.Scopes) > 16 {
		return errors.New("OIDC scopes cannot contain more than 16 values")
	}
	seen := map[string]bool{}
	for _, scope := range cfg.Scopes {
		scope = strings.TrimSpace(scope)
		if scope == "" {
			return errors.New("OIDC scopes cannot contain an empty value")
		}
		seen[scope] = true
	}
	if len(cfg.Scopes) > 0 && !seen["openid"] {
		return errors.New("OIDC scopes must include openid")
	}
	return nil
}

func validateOIDCHTTPSURL(name, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("OIDC %s must be an absolute HTTPS URL without credentials or fragment", name)
	}
	return nil
}

// setSSOProviderFactory overrides the SSO provider factory so tests can drive
// login with a mock IdP without real OIDC discovery.
func (s *Server) setSSOProviderFactory(f auth.ProviderFactory) { s.providers = f }

func customerCallbackMatches(raw, host string) bool {
	callback, err := url.Parse(raw)
	request, requestErr := url.Parse("https://" + host)
	if err != nil || requestErr != nil || callback.Scheme != "https" || callback.Hostname() == "" ||
		callback.User != nil || callback.EscapedPath() != "/auth/callback" ||
		callback.RawQuery != "" || callback.ForceQuery || callback.Fragment != "" {
		return false
	}
	callbackPort, requestPort := callback.Port(), request.Port()
	if callbackPort == "443" {
		callbackPort = ""
	}
	if requestPort == "443" {
		requestPort = ""
	}
	return callbackPort == requestPort && strings.EqualFold(callback.Hostname(), request.Hostname())
}

func (s *Server) providerForSignIn(r *http.Request, tenantID, mapped string) (auth.Provider, error) {
	if mapped != "" {
		if err := s.checkTenantLifecycle(r, tenantID); err != nil {
			return nil, err
		}
		if factory, ok := s.providers.(*oidcFactory); ok {
			return factory.forHost(r.Context(), tenantID, r.Host)
		}
	}
	return s.providers.For(r.Context(), tenantID)
}

// devModeHook is the ONLY entry point to dev-auth behavior. It is nil unless
// the binary was built with -tags devauth (internal/control/devauth.go), so a
// RELEASE binary contains no dev-auth logic, no dev literals, and nothing to
// misconfigure (RED-001/SEC-001 — the bypass is compiled out, not just
// warned about). The test binary installs its own hook (main_test.go); it
// never ships. The hook may fully handle the request (handled=true, e.g. a
// malformed tenant-override header → 400).
var devModeHook func(s *Server, w http.ResponseWriter, r *http.Request) (p *auth.Principal, handled bool)

// DevModeAvailable reports whether this binary is even capable of dev auth
// (i.e. was built with -tags devauth). main refuses AuthMode=dev otherwise.
func DevModeAvailable() bool { return devModeHook != nil }

// authenticate is the middleware that resolves a request's principal (if any) and
// injects it into the context. Per-route enforcement (401/403) happens later.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Login/callback/logout establish or consume credentials themselves and
		// never read a Principal. Skipping ambient resolution here also prevents
		// a permission-change rotation in middleware from racing the callback's
		// required login rotation and leaving two successor sessions.
		if strings.HasPrefix(r.URL.Path, "/auth/") {
			next.ServeHTTP(w, r)
			return
		}
		// Presentation resolves its own optional session. Public branding and
		// static UI assets have no principal to resolve or session to rotate.
		if r.URL.Path == "/branding" || strings.HasPrefix(r.URL.Path, "/ui/") {
			next.ServeHTTP(w, r)
			return
		}
		// AUTHZ-25: /metrics carries no principal — it is authorized by its own
		// scrape credential in requireMetricsScrape (or is open in local dev).
		// Skipping ambient resolution here keeps a configured scrape token from
		// being mis-resolved as a session/API bearer and warn-logging on every
		// scrape interval.
		if r.URL.Path == "/metrics" {
			next.ServeHTTP(w, r)
			return
		}
		boundRequest, err := s.bindCustomerHost(r)
		if err != nil {
			writeError(w, r, err)
			return
		}
		r = boundRequest
		// Dev auth exists only behind the compiled-in hook. In a release
		// build (hook nil) AuthMode=dev grants NOTHING — requests fall
		// through unauthenticated and the route layer 401s (and main has
		// already refused to boot; this is defense-in-depth).
		if s.cfg.AuthMode == "dev" && devModeHook != nil {
			p, handled := devModeHook(s, w, r)
			if handled {
				return
			}
			if p != nil {
				r = r.WithContext(auth.WithPrincipal(r.Context(), p))
			}
			next.ServeHTTP(w, r)
			return
		}
		r = r.WithContext(withPrincipalFailure(r.Context()))
		if p := s.resolvePrincipalAndRotate(w, r); p != nil {
			// One door for a screen, before any route: whatever a route allows, a screen sees what its board shows. Beside
			// the API, for the console's own files and the sign-in, it is nobody.
			if p.Screen != "" && !strings.HasPrefix(r.URL.Path, "/v1/") {
				next.ServeHTTP(w, r)
				return
			}
			if p.Screen != "" && !screenViewOf(p.ScreenLayout).may(p.Screen, r) {
				writeError(w, r, apierror.Forbidden("this is a screen: it shows its board and nothing else"))
				return
			}
			r = r.WithContext(auth.WithPrincipal(r.Context(), p))
		}
		next.ServeHTTP(w, r)
	})
}

// resolvePrincipal returns the caller's principal, or nil when unauthenticated,
// by resolving a bearer token or session cookie to a real principal. Dev auth
// never reaches here — it exists only behind devModeHook (compiled in via
// -tags devauth).
func (s *Server) resolvePrincipal(r *http.Request) *auth.Principal {
	return s.resolvePrincipalSession(nil, r)
}

// resolvePrincipalAndRotate is the HTTP-edge session path. It can return the
// replacement cookie required when effective authorization changed; callers
// without a ResponseWriter use resolvePrincipal and deliberately cannot rotate.
func (s *Server) resolvePrincipalAndRotate(w http.ResponseWriter, r *http.Request) *auth.Principal {
	return s.resolvePrincipalSession(w, r)
}

func (s *Server) resolvePrincipalSession(w http.ResponseWriter, r *http.Request) *auth.Principal {
	return s.resolvePrincipalSessionWith(w, r, s.resolveBearerPrincipal, s.loadSubjectAttributes)
}

// resolvePrincipalSessionWith keeps the bearer and subject-attribute lookups
// injectable for the bounded HTTP-edge regression test. Shipping callers always
// enter through resolvePrincipalSession, which supplies the real tenant-scoped
// token and user lookups.
func (s *Server) resolvePrincipalSessionWith(
	w http.ResponseWriter,
	r *http.Request,
	resolveBearer func(*http.Request, string) (*auth.Principal, error),
	loadAttributes func(context.Context, *auth.Principal) error,
) *auth.Principal {
	if token, ok := bearerTokenFromRequest(r); ok {
		p, err := resolveBearer(r, token)
		if err != nil {
			notePrincipalFailure(r.Context(), err)
			s.logResolveFailure(r.Context(), "bearer token resolve failed", err)
			return nil
		}
		if tenant := customerHostTenant(r.Context()); tenant != "" && p != nil && tenant != p.TenantID {
			return nil
		}
		return s.principalWithSubjectAttributes(r.Context(), p, loadAttributes)
	}
	if s.authn == nil {
		return nil
	}
	var (
		p           *auth.Principal
		replacement string
		err         error
	)
	if w == nil {
		p, err = s.authn.Resolve(r)
	} else {
		p, replacement, err = s.authn.ResolveAndRotateForTenant(r, customerHostTenant(r.Context()))
	}
	if err == nil && p == nil {
		if p, err = s.resolveScreen(r); p != nil && customerHostTenant(r.Context()) != "" && customerHostTenant(r.Context()) != p.TenantID {
			return nil
		}
	}
	if err != nil {
		notePrincipalFailure(r.Context(), err)
		s.logResolveFailure(r.Context(), "session resolve failed", err)
		return nil
	}
	if replacement != "" {
		s.sessions.SetCookie(w, replacement)
	}
	return s.principalWithSubjectAttributes(r.Context(), p, loadAttributes)
}

func bearerTokenFromRequest(r *http.Request) (string, bool) {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if h == "" {
		return "", false
	}
	scheme, token, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
		return "", true
	}
	return strings.TrimSpace(token), true
}

func acceptsExpectedTenant(pattern string) bool {
	return pattern == "/v1/agents" || pattern == "/v1/rollouts" || strings.HasPrefix(pattern, "/v1/rollouts/") ||
		pattern == "/v1/topology"
}

// requireMatchingTenantHint lets clients detect a stale browser session.
// The optional header can only narrow an already authenticated request.
func requireMatchingTenantHint(next apiHandler) apiHandler {
	return func(w http.ResponseWriter, r *http.Request) error {
		p := auth.PrincipalFrom(r.Context())
		const header = "X-Probectl-Tenant"
		expected := strings.TrimSpace(r.Header.Get(header))
		if p != nil && (len(r.Header.Values(header)) > 1 || (expected != "" && expected != p.TenantID)) {
			return apierror.Forbidden("request tenant no longer matches the session")
		}
		return next(w, r)
	}
}

func (s *Server) resolveBearerPrincipal(r *http.Request, token string) (*auth.Principal, error) {
	if s.pool == nil {
		return nil, store.ErrInvalidToken
	}
	ctx := r.Context()
	acceptedHash := crypto.Hash([]byte(token))
	res, err := store.NewMCPTokens(s.pool).AuthenticateFull(ctx, acceptedHash)
	if err != nil {
		return nil, err
	}
	if ofScreen(res.Scopes) { // it only works in the cookie of a screen
		return nil, store.ErrInvalidToken
	}
	return s.principalOfToken(r, res)
}

// principalOfToken returns the active person that a token belongs to, narrowed to the scopes of the token.
func (s *Server) principalOfToken(r *http.Request, res store.AuthResult) (*auth.Principal, error) {
	ctx, tenantID, userID := r.Context(), res.TenantID, res.UserID
	if asserted := strings.TrimSpace(r.Header.Get("X-Probectl-Tenant")); asserted != "" && asserted != tenantID {
		return nil, store.ErrInvalidToken
	}
	grants, err := permLoader{pool: s.pool}.ForUser(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	p := principalWithGrants(res, grants)
	// A token for a deprovisioned user is rejected as unauthenticated, not
	// merely stripped of permissions (AUTHZ-02).
	if err := s.inTenantID(ctx, tenantID, func(ctx context.Context, sc tenancy.Scope) error {
		u, err := (store.Users{}).Get(ctx, sc, userID)
		if err != nil {
			return err
		}
		if u.Status != "active" {
			return store.ErrInvalidToken
		}
		p.Email = u.Email
		p.DisplayName = u.DisplayName
		return nil
	}); err != nil {
		return nil, err
	}
	// INV-03/RT-02: a scoped token exercises only its permission subset, not the
	// owner's full RBAC (e.g. a read-only token cannot call a write route).
	p = narrowPrincipalToScopes(p, res.Scopes)
	// INV-03/RT-02: audit the first use of a token (id only, never the secret) in
	// the tenant chain, best-effort so an audit hiccup never turns into a 401.
	if res.FirstUse {
		_ = s.inTenantID(ctx, tenantID, func(ctx context.Context, sc tenancy.Scope) error {
			return s.recordAudit(ctx, sc, r, "apitoken.first_use", res.TokenID, map[string]any{"user": userID})
		})
	}
	return p, nil
}

// principalWithSubjectAttributes attaches the complete subject attribute set or
// refuses the incomplete principal. Returning nil makes both bearer and session
// authentication fail closed before route RBAC can run.
func (s *Server) principalWithSubjectAttributes(
	ctx context.Context,
	p *auth.Principal,
	loadAttributes func(context.Context, *auth.Principal) error,
) *auth.Principal {
	if p == nil {
		return nil
	}
	if err := loadAttributes(ctx, p); err != nil {
		s.logResolveFailure(ctx, "subject attribute load failed; authentication refused", err,
			"tenant_id", p.TenantID, "user_id", p.UserID)
		return nil
	}
	return p
}

// loadSubjectAttributes attaches the principal's ABAC subject attributes (S31):
// the user's SCIM-provisioned attributes plus the derived "mfa" flag. They are
// read tenant-scoped (RLS), so a request can only carry its own tenant's data.
func (s *Server) loadSubjectAttributes(ctx context.Context, p *auth.Principal) error {
	if p == nil || s.pool == nil {
		return nil
	}
	return loadSubjectAttributesWith(ctx, p, s.inTenantID, (store.Users{}).Get)
}

func loadSubjectAttributesWith(
	ctx context.Context,
	p *auth.Principal,
	inTenant func(context.Context, string, func(context.Context, tenancy.Scope) error) error,
	getUser func(context.Context, tenancy.Scope, string) (*store.User, error),
) error {
	var directoryAttributes map[string]string
	if err := inTenant(ctx, p.TenantID, func(ctx context.Context, sc tenancy.Scope) error {
		u, err := getUser(ctx, sc, p.UserID)
		if err != nil {
			return err
		}
		// A failed post-deprovision session/token cleanup must not leave a
		// usable principal. Recheck mutable directory status on every request
		// under the authenticated tenant's storage scope.
		if u.Status != "active" {
			return store.ErrInvalidToken
		}
		directoryAttributes = u.Attributes
		return nil
	}); err != nil {
		return err
	}
	p.Attributes = composeSubjectAttributes(directoryAttributes, p.MFASatisfied)
	return nil
}

// composeSubjectAttributes combines mutable directory attributes with
// authentication-derived state. Reserved derived values are assigned last so
// SCIM input can neither forge nor downgrade the server's MFA decision.
func composeSubjectAttributes(directory map[string]string, mfaSatisfied bool) map[string]string {
	attrs := make(map[string]string, len(directory)+1)
	for k, v := range directory {
		attrs[k] = v
	}
	attrs["mfa"] = boolStr(mfaSatisfied)
	return attrs
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// principalTenant returns the caller's tenant ID, or a 401 when unauthenticated.
// Used by handlers that key a non-RLS store (e.g. the path store) by tenant; RLS
// handlers go through inTenant instead.
func (s *Server) principalTenant(r *http.Request) (string, error) {
	p := auth.PrincipalFrom(r.Context())
	if p == nil {
		return "", unauthenticated(r)
	}
	return p.TenantID, nil
}

// requirePermission wraps an /v1 handler with authn + RBAC enforcement: 401 when
// unauthenticated, 403 when the principal lacks perm. perm "" requires only that
// the caller is authenticated. The tenant boundary is enforced first (the
// principal already carries exactly one tenant).
func (s *Server) requirePermission(perm string, h apiHandler) apiHandler {
	return s.requirePermissionMode(perm, false, h)
}

// requireAnyPermission is the route-edge half of resource-scoped RBAC. It lets
// a valid scoped grant reach a handler that will first resolve the concrete
// resource through tenant RLS and then call Principal.HasAt on that lineage.
func (s *Server) requireAnyPermission(perm string, h apiHandler) apiHandler {
	return s.requirePermissionMode(perm, true, h)
}

func (s *Server) requirePermissionMode(perm string, allowScoped bool, h apiHandler) apiHandler {
	return func(w http.ResponseWriter, r *http.Request) error {
		p := auth.PrincipalFrom(r.Context())
		if p == nil {
			return unauthenticated(r)
		}
		// Tenant lifecycle (S-T1): a suspended/offboarded tenant's users are
		// rejected. Keyed strictly by the principal's OWN tenant — the check
		// can never consult another tenant's state.
		if err := s.checkTenantLifecycle(r, p.TenantID); err != nil {
			return err
		}
		// SEC-005: when the deployment requires MFA (PROBECTL_REQUIRE_MFA), a
		// session the IdP did not assert a second factor for is refused — at
		// REQUEST time, so even single-factor sessions minted before the flag
		// was set are rejected. Default off (no change for single-factor deploys).
		if s.requireMFA && !p.MFASatisfied {
			return apierror.Forbidden("multi-factor authentication required")
		}
		if perm != "" {
			// One door for the whole order (S-6357f747): RBAC per mode, then
			// the tenant's ABAC deny-override — a policy may DENY a permission
			// an RBAC role grants (S31) — with policy loading fail closed.
			mode := auth.RBACGlobal
			if allowScoped {
				mode = auth.RBACAnyScope
			}
			if err := s.authorize(r.Context(), p, perm, mode, nil); err != nil {
				return err
			}
		}
		return h(w, r)
	}
}

// --- SSO login handlers (public; not /v1) ---

// handleLogin begins the OIDC authorization-code flow: it resolves the target
// tenant, sets short-lived state+tenant cookies, and redirects to the IdP.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) error {
	tid := tenancy.DefaultTenantID
	mapped, err := s.brandLoginTenant(r)
	if err != nil {
		return err
	}
	if mapped != "" {
		tid = tenancy.ID(mapped)
	}
	if q := r.URL.Query().Get("tenant"); q != "" {
		if !uuidRe.MatchString(q) {
			return apierror.BadRequest("tenant must be a tenant UUID")
		}
		if mapped != "" && q != mapped {
			return apierror.NotFound("sign-in tenant unavailable on this host")
		}
		if mapped == "" && s.customerBranding != nil {
			host, err := s.customerBranding.HostForTenant(r.Context(), q)
			if err != nil {
				return apierror.Unavailable("sign-in routing is temporarily unavailable")
			}
			if host != "" {
				// Send browsers to the customer's sign-in shell first. OAuth
				// starts on the same host so its state cookie reaches the callback.
				destination := url.URL{Scheme: "https", Host: host, Path: "/auth/login"}
				if acceptsLoginHTML(r.Header.Get("Accept")) {
					destination.Path = "/ui/"
				}
				w.Header().Add("Vary", "Accept")
				w.Header().Set("Cache-Control", "no-store")
				http.Redirect(w, r, destination.String(), http.StatusSeeOther)
				return nil
			}
		}
		tid = tenancy.ID(q)
	}
	// A tenant whose admin configured SAML signs in there (blind test G2).
	if samlLogin, err := s.samlLoginFor(r.Context(), tid.String()); err != nil {
		return err
	} else if samlLogin != "" {
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, samlLogin, http.StatusFound)
		return nil
	}
	prov, err := s.providerForSignIn(r, tid.String(), mapped)
	if err != nil {
		if s.writeCustomerLoginRefusal(w, r, mapped, err) {
			return nil
		}
		return err
	}
	if err := s.dropDeadSession(w, r); err != nil {
		return err
	}
	state, err := auth.RandomToken()
	if err != nil {
		return err
	}
	nonce, err := auth.RandomToken()
	if err != nil {
		return err
	}
	codeVerifier, err := crypto.NewPKCEVerifier()
	if err != nil {
		return err
	}
	s.setOAuthCookie(w, oauthStateCookie, state)
	s.setOAuthCookie(w, oauthNonceCookie, nonce)
	s.setOAuthCookie(w, oauthPKCECookie, codeVerifier)
	s.setOAuthCookie(w, oauthTenantCookie, tid.String())
	if mapped != "" {
		s.setOAuthCookie(w, oauthBrandCookie, mapped)
	} else if _, err := r.Cookie(oauthBrandCookie); err == nil {
		s.clearOAuthCookie(w, oauthBrandCookie)
	}
	http.Redirect(w, r, prov.AuthCodeURL(state, nonce, codeVerifier), http.StatusFound)
	return nil
}

// dropDeadSession clears a revoked or expired predecessor session before a
// NEW IdP flow starts, so reactivation can recover without reusing a
// tombstone at callback. Live predecessors are kept: competing callbacks must
// still atomically consume exactly one successor.
func (s *Server) dropDeadSession(w http.ResponseWriter, r *http.Request) error {
	if oldToken := auth.TokenFromRequest(r); oldToken != "" {
		previous, err := s.sessions.Resolve(r.Context(), oldToken)
		if err != nil {
			return apierror.Unavailable("session state is temporarily unavailable")
		}
		if previous == nil {
			s.sessions.ClearCookie(w)
		}
	}
	return nil
}

// ssoAction is what handleCallback must do once it has resolved an SSO identity
// against the tenant directory (AUTHZ-03). The ID token's (issuer, subject)
// pair — not the mutable, IdP-settable email — is the account's stable key.
type ssoAction int

const (
	ssoDeny      ssoAction = iota // refuse the login (401)
	ssoLogin                      // an existing account resolved: log it in as-is
	ssoLink                       // a pre-provisioned account: bind (iss,sub) once, then log in
	ssoProvision                  // no account yet: JIT-provision (subject to jitAllowed)
)

// decideSSOBinding is the pure (issuer, subject)/email binding policy (AUTHZ-03).
// bySub is the account already bound to the token's (issuer, subject); byEmail
// is the account currently holding the token's email. Either may be nil. The
// returned user is the account to proceed with (nil for deny/provision). It
// touches no database, so the whole policy is exercised in plain `go test`.
func decideSSOBinding(ident auth.Identity, bySub, byEmail *store.User) (ssoAction, *store.User) {
	// (a) An IdP that reports the email UNVERIFIED must never authenticate; the
	// email claim is attacker-controlled otherwise. Absent (nil) is tolerated at
	// this blanket gate — it is still refused below before it can LINK an account.
	if ident.EmailVerified != nil && !*ident.EmailVerified {
		return ssoDeny, nil
	}
	bound := ident.Issuer != "" && ident.Subject != ""
	// An account already bound to this exact (iss, sub) is the authoritative
	// match — even if the email claim has since changed at the IdP.
	if bound && bySub != nil {
		return ssoLogin, bySub
	}
	if byEmail != nil {
		// (b) The email belongs to an account already bound to a DIFFERENT
		// (iss, sub) — bySub was nil above, so any stored binding differs. A
		// second subject must not take over the first subject's account.
		if byEmail.OIDCSubject != "" {
			return ssoDeny, nil
		}
		if bound {
			// (c) First OIDC login for a pre-provisioned/SCIM account: link the
			// (iss, sub) exactly once. Linking by the email claim is only safe
			// when the IdP explicitly VERIFIED that email.
			if ident.EmailVerified == nil || !*ident.EmailVerified {
				return ssoDeny, nil
			}
			return ssoLink, byEmail
		}
		// No (iss, sub) to bind — a non-OIDC provider (e.g. a test fake). Keep
		// the historical email match; the real OIDC path always carries both.
		return ssoLogin, byEmail
	}
	return ssoProvision, nil
}

// handleCallback completes login: it checks the CSRF state, exchanges the code,
// provisions/loads the user within the tenant, mints a session, and sets the
// session cookie.
func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	if errCode := q.Get("error"); errCode != "" {
		return apierror.Unauthorized("sso error: " + errCode)
	}
	stateCookie, _ := r.Cookie(oauthStateCookie)
	// SEC-001: compare the single-use CSRF state in constant time (consistent
	// with the rest of the auth code) so a timing side channel can't probe the
	// expected value byte-by-byte.
	if stateCookie == nil || q.Get("state") == "" ||
		!crypto.ConstantTimeEqual([]byte(stateCookie.Value), []byte(q.Get("state"))) {
		return apierror.BadRequest("invalid oauth state")
	}
	tid := tenancy.DefaultTenantID
	if c, _ := r.Cookie(oauthTenantCookie); c != nil && uuidRe.MatchString(c.Value) {
		tid = tenancy.ID(c.Value)
	}
	mapped, err := s.callbackBrandTenant(w, r, tid)
	if err != nil {
		return err
	}
	code := q.Get("code")
	if code == "" {
		return apierror.BadRequest("missing authorization code")
	}
	prov, err := s.providerForSignIn(r, tid.String(), mapped)
	if err != nil {
		return err
	}
	pkceCookie, _ := r.Cookie(oauthPKCECookie)
	if pkceCookie == nil || pkceCookie.Value == "" {
		return apierror.Unauthorized("missing PKCE code verifier")
	}
	// The verifier is a single-login credential. Expire it before the network
	// exchange so callback retries cannot reuse it after any exchange attempt.
	s.clearOAuthCookie(w, oauthPKCECookie)
	ident, err := prov.Exchange(r.Context(), code, pkceCookie.Value)
	if err != nil {
		s.log.Warn("sso exchange failed", "error", err)
		s.recordAuthFailure(r, tid.String(), "", "sso_exchange_failed")
		return apierror.Unauthorized("sso exchange failed")
	}
	if ident.Email == "" {
		s.recordAuthFailure(r, tid.String(), "", "no_email_from_idp")
		return apierror.Unauthorized("identity provider returned no email")
	}
	// SEC-004: the ID token's nonce claim must equal the value minted at
	// login (stored in the transient cookie). A missing cookie or a mismatch
	// REFUSES the login — replayed/substituted ID tokens fail closed.
	nonceCookie, _ := r.Cookie(oauthNonceCookie)
	// SEC-001: constant-time compare of the single-use replay nonce.
	if nonceCookie == nil || nonceCookie.Value == "" ||
		!crypto.ConstantTimeEqual([]byte(ident.Nonce), []byte(nonceCookie.Value)) {
		s.log.Warn("sso nonce mismatch", "have_cookie", nonceCookie != nil)
		s.recordAuthFailure(r, tid.String(), ident.Email, "oidc_nonce_mismatch")
		return apierror.Unauthorized("oidc nonce mismatch")
	}
	s.clearOAuthCookie(w, oauthNonceCookie)
	// AUTHZ-06: JIT-provision a first-time SSO user ONLY when the login used the
	// tenant's OWN IdP, or on a single-tenant deployment. Otherwise a user of the
	// shared deployment/environment IdP could join any tenant that lacks its own
	// IdP — enumerating tenants and planting rows in other customers' directories.
	// A fallback-IdP identity must be pre-provisioned (SCIM/directory) in the
	// tenant it logs into.
	jitAllowed := s.cfg == nil || s.cfg.DeploymentProfile == "" || s.cfg.DeploymentProfile == "single"
	if !jitAllowed {
		if src, ok := s.providers.(interface {
			SourceFor(context.Context, string) (string, error)
		}); ok {
			if source, serr := src.SourceFor(r.Context(), tid.String()); serr == nil && source == "tenant" {
				jitAllowed = true
			}
		}
	}

	if err := s.finishSSOLogin(w, r, tid, mapped, ident, jitAllowed); err != nil {
		return err
	}
	s.clearOAuthCookie(w, oauthStateCookie)
	s.clearOAuthCookie(w, oauthTenantCookie)
	http.Redirect(w, r, "/", http.StatusFound)
	return nil
}

// finishSSOLogin binds a verified IdP identity to the tenant directory and
// mints the session. OIDC and SAML (blind test G2) share it, so both reach the
// same account binding (AUTHZ-03), provisioning rule (AUTHZ-06), audit and
// session; jitAllowed says whether a first-time user may be created.
func (s *Server) finishSSOLogin(w http.ResponseWriter, r *http.Request, tid tenancy.ID, mapped string, ident *auth.Identity, jitAllowed bool) error {
	// Per-account throttle (U-024): a locked account is refused even with a
	// successful IdP exchange; later failures below count against it.
	if err := s.checkAccountThrottle(w, tid.String(), ident.Email); err != nil {
		return err
	}

	// The IdP exchange can outlive the hostname assignment that routed it.
	// Confirm the current assignment before touching the tenant directory.
	currentHostTenant, err := s.brandLoginTenant(r)
	if err != nil {
		return err
	}
	if currentHostTenant != mapped {
		return apierror.Unauthorized("sign-in host mapping changed")
	}

	var user *store.User
	err = tenancy.InTenant(tenancy.WithTenant(r.Context(), tid), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		// orNil turns a tenant-scoped NotFound into a nil candidate so the pure
		// binding policy can reason over "present vs absent"; other errors (RLS,
		// infrastructure) still propagate and fail the login.
		orNil := func(u *store.User, e error) (*store.User, error) {
			if e != nil {
				if de, ok := apierror.As(e); ok && de.Kind == apierror.KindNotFound {
					return nil, nil
				}
				return nil, e
			}
			return u, nil
		}
		// AUTHZ-03: the (issuer, subject) pair is the stable account key. Resolve
		// it first; the email lookup only ever links a first-time or legacy row.
		bound := ident.Issuer != "" && ident.Subject != ""
		var bySub *store.User
		if bound {
			var e error
			if bySub, e = orNil(store.Users{}.GetByOIDC(ctx, sc, ident.Issuer, ident.Subject)); e != nil {
				return e
			}
		}
		byEmail, e := orNil(store.Users{}.GetByEmail(ctx, sc, ident.Email))
		if e != nil {
			return e
		}
		action, u := decideSSOBinding(*ident, bySub, byEmail)
		switch action {
		case ssoDeny:
			// AUTHZ-03: a refused binding — an IdP-unverified email, or a second
			// subject claiming an account already bound to a different subject —
			// is an identity-level rejection: 401, no session, no row written.
			return apierror.Unauthorized("sso identity binding refused")
		case ssoLink:
			// First OIDC login for a pre-provisioned account: bind its (iss, sub)
			// exactly once (the DB guard + partial-unique index fail closed).
			if u, e = (store.Users{}).BindOIDC(ctx, sc, u.ID, ident.Issuer, ident.Subject); e != nil {
				return e
			}
		case ssoProvision:
			if !jitAllowed {
				// Fail closed: no row is created in this tenant (AUTHZ-06).
				return apierror.Forbidden("identity is not provisioned in this tenant")
			}
			// Just-in-time provisioning: a first-time SSO user is created with
			// NO roles (secure default) — an admin grants access explicitly.
			if u, e = (store.Users{}).Create(ctx, sc, ident.Email, ident.DisplayName); e != nil {
				return e
			}
			// Bind the JIT account to its (iss, sub) so a later subject reusing
			// the same email cannot take it over (AUTHZ-03). A non-OIDC provider
			// carries no pair and keeps the historical email-only behavior.
			if bound {
				if u, e = (store.Users{}).BindOIDC(ctx, sc, u.ID, ident.Issuer, ident.Subject); e != nil {
					return e
				}
			}
		}
		// A deprovisioned account must not be able to log back in via SSO
		// (AUTHZ-02). A just-provisioned JIT user is created active, so this
		// only refuses a pre-existing non-active user; no session is minted.
		if u.Status != "active" {
			return apierror.Unauthorized("account is not active")
		}
		user = u
		// Record the authentication as a data-access action, in the same tx
		// (tamper-evident, RLS-scoped to the tenant the login resolved to).
		// AUD-10: carry ip / user-agent hash / request id / outcome.
		_, e = audit.TenantAppend(ctx, sc, ident.Email, "auth.login", u.ID,
			s.withRequestContext(r, map[string]any{"subject": ident.Subject}, "success"))
		return e
	})
	if err != nil {
		s.authLimiter.Fail(acctKey(tid.String(), ident.Email))
		// AUD-10: audit an identity-level rejection (unprovisioned / deactivated
		// account). Infrastructure errors are not login failures, so only the
		// auth-rejection apierror kinds are recorded as such; the rolled-back tx
		// discarded any in-tx audit, so this runs in its own tx.
		if de, ok := apierror.As(err); ok && (de.Kind == apierror.KindForbidden || de.Kind == apierror.KindUnauthorized) {
			s.recordAuthFailure(r, tid.String(), ident.Email, "identity_rejected")
		}
		return err
	}

	grants, err := (permLoader{pool: s.pool}).ForUser(r.Context(), tid.String(), user.ID)
	if err != nil {
		return err
	}
	newSession := auth.Session{
		TenantID:          tid.String(),
		UserID:            user.ID,
		Email:             user.Email,
		DisplayName:       user.DisplayName,
		MFASatisfied:      ident.MFASatisfied, // SEC-005: from the ID token's amr/acr
		TimeZone:          prefOrDefault(ident.TimeZone, "UTC"),
		Locale:            prefOrDefault(ident.Locale, "en"),
		TenantTimeZone:    "UTC",
		TenantLocale:      "en",
		AuthorizationHash: auth.PermissionGrantFingerprint(grants),
	}
	// A completed IdP login is fresh authentication authority, not a permission
	// refresh. It atomically consumes any predecessor while adopting the new
	// identity/MFA/lifetime; a concurrent loser must not mint a second session.
	token, err := s.sessions.ReplaceAuthenticated(r.Context(), auth.TokenFromRequest(r), newSession)
	if errors.Is(err, auth.ErrSessionNotFound) {
		return apierror.Unauthorized("session was already replaced by a concurrent login")
	}
	if err != nil {
		return err
	}
	// Successful login ends both backoff chains (U-024).
	s.authLimiter.Success("ip:" + s.clientIP(r))
	s.authLimiter.Success(acctKey(tid.String(), ident.Email))
	s.sessions.SetCookie(w, token)
	return nil
}

func (s *Server) callbackBrandTenant(w http.ResponseWriter, r *http.Request, tenant tenancy.ID) (string, error) {
	mapped, err := s.brandLoginTenant(r)
	if err != nil {
		return "", err
	}
	brandCookie, _ := r.Cookie(oauthBrandCookie)
	if (mapped != "" && mapped != tenant.String()) ||
		(brandCookie != nil && (mapped == "" || mapped != brandCookie.Value)) {
		return "", apierror.Unauthorized("sign-in host mapping changed")
	}
	if brandCookie != nil {
		s.clearOAuthCookie(w, oauthBrandCookie)
	}
	return mapped, nil
}

// handleLogout revokes the session and clears the cookie.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) error {
	// AUD-10: logout is not behind the auth middleware, so resolve the principal
	// from the session token BEFORE revoking it, to attribute the audit.
	var p *auth.Principal
	if s.authn != nil {
		p, _ = s.authn.Resolve(r)
	}
	if s.sessions != nil {
		if err := s.sessions.Revoke(r.Context(), auth.TokenFromRequest(r)); err != nil {
			return err
		}
		s.sessions.ClearCookie(w)
		if screenToken(r) != "" { // who signs out wants nothing of theirs, and nobody's screen, left in this browser
			http.SetCookie(w, s.sessions.StrictCookie(screenCookie, "", time.Unix(1, 0)))
		}
	}
	// AUD-10: record the logout (best-effort — the session is already revoked, so
	// a momentary audit-DB blip must not fail the logout).
	if p != nil && s.pool != nil && p.TenantID != "" {
		actor := p.Email
		if actor == "" {
			actor = p.UserID
		}
		data := s.withRequestContext(r, map[string]any{}, "success")
		if err := tenancy.InTenant(tenancy.WithTenant(r.Context(), tenancy.ID(p.TenantID)), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
			_, e := audit.TenantAppend(ctx, sc, actor, "auth.logout", p.UserID, data)
			return e
		}); err != nil {
			s.log.Warn("could not record logout audit", "error", err.Error())
		}
	}
	// The session here is over. That with the company's sign-in goes on, and signs the next person at this computer in
	// again without a password, so the answer says where it ends (DPR-1437).
	if page := s.companySignOut(r, p); page != "" {
		writeJSON(w, http.StatusOK, map[string]string{"company_sign_out": page})
		return nil
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

const companySignOutPatience = 3 * time.Second

// companySignOut is where somebody ends the sign-in with the company, or "" if nobody knows.
func (s *Server) companySignOut(r *http.Request, p *auth.Principal) string {
	if p == nil || p.TenantID == "" || s.providers == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(r.Context(), companySignOutPatience)
	defer cancel()
	provider, err := s.providers.For(ctx, p.TenantID)
	if err != nil {
		return ""
	}
	if signs, can := provider.(auth.SignOutProvider); can {
		return signs.SignOutURL()
	}
	return ""
}

// handleMe returns the authenticated caller's tenant, identity, and effective
// permissions. Requires authentication but no specific permission.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) error {
	p := auth.PrincipalFrom(r.Context())
	if p == nil {
		return apierror.Unauthorized("authentication required")
	}
	// AUTHZ-06: the human-readable tenant name/slug is disclosed ONLY to a user
	// who holds at least one grant in the tenant. A role-less user (e.g. a
	// just-JIT-provisioned or not-yet-authorized account) sees their tenant_id
	// but not the name/slug, so /me cannot be used to enumerate tenant names.
	tenantName, tenantSlug := "", ""
	if len(p.Permissions) > 0 {
		// A user with at least one grant may see the tenant name/slug; the
		// tenant_id is the safe fallback (e.g. DB-less dev), the DB supplies the
		// real name when present. A role-less user gets neither (no enumeration).
		tenantName, tenantSlug = p.TenantID, p.TenantID
		if s.pool != nil {
			if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
				// The principal's tenant is both the explicit predicate and the
				// FORCE RLS setting. /me must never become a tenant-name
				// enumeration path.
				return sc.Q.QueryRow(ctx, `
				SELECT name, slug
				  FROM public.probectl_current_tenant_identity()
				 WHERE id = $1`, sc.Tenant.String()).Scan(&tenantName, &tenantSlug)
			}); err != nil {
				return err
			}
		}
	}
	perms := make([]string, 0, len(p.Permissions))
	for k := range p.Permissions {
		perms = append(perms, k)
	}
	sort.Strings(perms)
	response := map[string]any{
		"tenant_id":         p.TenantID,
		"tenant_name":       tenantName,
		"tenant_slug":       tenantSlug,
		"user_id":           p.UserID,
		"email":             p.Email,
		"display_name":      p.DisplayName,
		"mfa_satisfied":     p.MFASatisfied,
		"time_zone":         prefOrDefault(p.TimeZone, "UTC"),
		"locale":            prefOrDefault(p.Locale, "en"),
		"tenant_time_zone":  prefOrDefault(p.TenantTimeZone, "UTC"),
		"tenant_locale":     prefOrDefault(p.TenantLocale, "en"),
		"permissions":       perms,
		"has_scoped_grants": p.HasScopedGrants(),
		"licensed_surfaces": s.licensedSurfaces(),
	}
	if p.Screen != "" {
		response["screen"] = map[string]string{"dashboard_id": p.Screen}
	}
	if s.discoveryInventoryAvailable != nil && p.HasAny(permNMSImportWrite) && s.discoveryInventoryAvailable(p.TenantID) {
		response["rmm_inventory_sync"] = true
	}
	writeJSON(w, http.StatusOK, response)
	return nil
}

// licensedSurfaces names the licensed tenant surfaces this server serves, so
// the console asks only for the ones that exist instead of collecting a 404 on
// every page (DPR-1105). An unlicensed feature is absent here and stays hidden
// everywhere but Admin, Editions.
func (s *Server) licensedSurfaces() []string {
	on := []string{}
	if s.remediation != nil {
		on = append(on, "remediation")
	}
	if s.keyManager != nil {
		on = append(on, "security_keys")
	}
	if s.providerPlane != nil {
		on = append(on, "provider")
	}
	return on
}

func prefOrDefault(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

// setOAuthCookie writes a short-lived, HttpOnly transient OAuth cookie.
func (s *Server) setOAuthCookie(w http.ResponseWriter, name, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure(),
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(oauthCookieTTL),
	})
}

func (s *Server) clearOAuthCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// principalFailure carries why the request's credential did not resolve to a
// principal, so the route edge can tell a quarantined tenant (D-62) why it is
// refused. Only that cause and an unreachable database are ever surfaced;
// every other failure stays a plain 401 (no oracle on why a credential is bad).
type principalFailureKey struct{}

type principalFailure struct{ err error }

func withPrincipalFailure(ctx context.Context) context.Context {
	return context.WithValue(ctx, principalFailureKey{}, &principalFailure{})
}

func notePrincipalFailure(ctx context.Context, err error) {
	if h, ok := ctx.Value(principalFailureKey{}).(*principalFailure); ok && h.err == nil {
		h.err = err
	}
}

// unauthenticated is the 401 of a request with no principal — or, when its
// credential was valid but belongs to a quarantined tenant, the actionable
// 503 tenant_quarantined. A credential reaches the tenant's own (refused)
// storage only after its pre-tenant hash lookup matched, so this tells
// nothing to a caller without a real credential.
//
// A credential that could not be checked because the database was unreachable
// (a lost writer, a connection the failover dropped) is a retryable 503, not a
// 401: the session may be perfectly valid, and a 401 would send its holder to
// sign in again against the same unreachable database. The cause is the
// connection, never the credential, so a caller learns nothing about either.
func unauthenticated(r *http.Request) error {
	if h, ok := r.Context().Value(principalFailureKey{}).(*principalFailure); ok {
		if qerr, quarantined := quarantineAPIError(h.err); quarantined {
			return qerr
		}
		if credentialStoreUnreachable(h.err) {
			return apierror.Unavailable("authentication is unavailable: the database is unreachable; retry shortly")
		}
	}
	return apierror.Unauthorized("authentication required")
}

// credentialStoreUnreachable reports whether a credential failed to resolve
// because no database session could carry the lookup: the connection was
// refused, dropped or timed out, or the server was shutting down or starting.
// Every other failure (an unknown, revoked or malformed credential, a refused
// statement) stays a credential failure.
func credentialStoreUnreachable(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		// Class 08 is a connection exception; 57P01..57P03 are the server
		// shutting down, crashing or not yet accepting connections.
		return strings.HasPrefix(pgErr.Code, "08") || strings.HasPrefix(pgErr.Code, "57P")
	}
	var connectErr *pgconn.ConnectError
	var netErr net.Error
	return errors.As(err, &connectErr) || errors.As(err, &netErr) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// logResolveFailure logs a failed credential resolution. A quarantined
// tenant's every request fails this way, and its cause is already logged
// (and audited) by the quarantine supervisor, so it is logged at debug
// rather than a warning per request (DPR-383). So is a caller who hung up: a
// closed page is no credential that failed.
func (s *Server) logResolveFailure(ctx context.Context, msg string, err error, about ...any) {
	level := slog.LevelWarn
	if errors.Is(err, tenancy.ErrTenantQuarantined) || errors.Is(ctx.Err(), context.Canceled) {
		level = slog.LevelDebug
	}
	s.log.Log(ctx, level, msg, append(about, "error", err)...)
}
