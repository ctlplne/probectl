// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Auth-endpoint brute-force protection (U-024): /auth/login and
// /auth/callback are throttled per source IP, and the callback additionally
// per account once the IdP exchange identifies one. Lockouts back off
// exponentially and are audited.

// newAuthLimiter builds the limiter from config (zero values = the limiter's
// safe defaults: 5 failures / 1m window / 1m lockout doubling to 1h) and
// wires the lockout audit seam.
func (s *Server) newAuthLimiter(cfg *config.Config) *auth.Limiter {
	l := auth.NewLimiter(cfg.AuthRateMaxFailures, cfg.AuthRateWindow, cfg.AuthRateLockout)
	l.OnLockout = func(key string, failures int, lockout time.Duration) {
		// Loud either way; account lockouts also land in the tenant's
		// tamper-evident audit stream (guardrail 7).
		s.log.Warn("auth lockout", "key", key, "failures", failures, "lockout", lockout.String())
		tid, email, ok := splitAcctKey(key)
		if !ok || s.pool == nil {
			return
		}
		if err := s.inTenantID(context.Background(), tid, func(ctx context.Context, sc tenancy.Scope) error {
			_, err := audit.TenantAppend(ctx, sc, email, "auth.lockout", email, map[string]any{
				"failures": failures, "lockout": lockout.String(), "dimension": "account",
			})
			return err
		}); err != nil {
			// CODE-002: surface a failed lockout-audit write (the lockout already
			// applied; the audit record must not vanish silently).
			s.log.Warn("failed to persist auth.lockout audit record", "tenant_id", tid, "error", err.Error())
		}
	}
	return l
}

func acctKey(tenantID, email string) string { return "acct:" + tenantID + ":" + email }

func splitAcctKey(key string) (tenantID, email string, ok bool) {
	rest, found := strings.CutPrefix(key, "acct:")
	if !found {
		return "", "", false
	}
	tenantID, email, found = strings.Cut(rest, ":")
	return tenantID, email, found && tenantID != "" && email != ""
}

// clientIP is the throttle key source. It is the transport peer unless that
// peer is one of the operator-declared trusted proxies (PROBECTL_TRUSTED_PROXIES,
// DPR-039), in which case the nearest untrusted X-Forwarded-For hop is the
// client. Forwarded headers from any other peer are spoofable and ignored.
func (s *Server) clientIP(r *http.Request) string {
	var trusted []netip.Prefix
	if s != nil && s.cfg != nil {
		trusted = s.cfg.TrustedProxies
	}
	return auth.ClientIP(r.RemoteAddr, r.Header, trusted)
}

// throttleAuth wraps an auth endpoint with the per-IP gate. It counts only
// FAILURES (AUTHZ-04): a locked source gets 429 + Retry-After without the
// handler running (Allow, which does not increment), and a FAILED attempt
// (the handler returns an auth error) increments the per-IP counter. A
// successful request — a completed login, or any of the 50 successful
// enrollments from one shared ingress IP — never counts, so legitimate
// traffic cannot lock a source out.
func (s *Server) throttleAuth(h apiHandler) apiHandler { return s.throttleAs("ip:", h) }

// throttleScreen counts wrong codes of screens on their own: whoever mistypes one in the hallway does not lock out the
// office that shares the address.
func (s *Server) throttleScreen(h apiHandler) apiHandler { return s.throttleAs("screen-ip:", h) }

func (s *Server) throttleAs(prefix string, h apiHandler) apiHandler {
	return func(w http.ResponseWriter, r *http.Request) error {
		ipKey := prefix + s.clientIP(r)
		ok, retry := s.authLimiter.Allow(ipKey)
		if !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds()+0.5)))
			return apierror.RateLimited("too many authentication attempts — retry later")
		}
		err := h(w, r)
		if isAuthFailure(err) {
			s.authLimiter.Fail(ipKey)
		}
		return err
	}
}

// throttleWebhook rate-limits the UNAUTHENTICATED webhook ingress (AUTHZ-19)
// against credential-id / signature brute force. It reuses the U-024 per-IP
// limiter, clientIP source, and failure-accounting of throttleAuth, but keys on
// a webhook-specific namespace so a flood against the ingest surface never locks
// a deployment's SSO out (and vice versa). Each FAILED delivery — the shared
// generic 401 (webhookAuthFailed) or the lifecycle 403 — counts against BOTH the
// source IP AND the targeted credential id; a locked source OR a hammered
// credential id gets 429 + Retry-After without the handler running. A successful
// (accepted) delivery never counts, so a busy legitimate webhook source is never
// locked out.
func (s *Server) throttleWebhook(h apiHandler) apiHandler {
	return func(w http.ResponseWriter, r *http.Request) error {
		keys := []string{"wh-ip:" + s.clientIP(r), "wh-cred:" + r.PathValue("id")}
		for _, key := range keys {
			ok, retry := s.authLimiter.Allow(key)
			if !ok {
				w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds()+0.5)))
				return apierror.RateLimited("too many webhook attempts — retry later")
			}
		}
		err := h(w, r)
		if isAuthFailure(err) {
			for _, key := range keys {
				s.authLimiter.Fail(key)
			}
		}
		return err
	}
}

// isAuthFailure reports whether a handler error is a rejected authentication
// attempt (bad state/nonce/exchange/token/proof) that should count against the
// source's budget. Infrastructure errors (an IdP being unavailable, an internal
// fault) and the rate-limit response itself do not count, so an outage cannot
// lock out every user.
func isAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	if de, ok := apierror.As(err); ok {
		switch de.Kind {
		case apierror.KindUnauthorized, apierror.KindBadRequest, apierror.KindValidation, apierror.KindForbidden:
			return true
		}
		return false
	}
	// A non-domain error is an unexpected internal fault: do not count it.
	return false
}

// checkAccountThrottle gates the post-exchange account dimension: a locked
// account is refused even when the IdP exchange succeeded (stolen-code
// replay or an IdP-side loop keeps hitting the wall here).
func (s *Server) checkAccountThrottle(w http.ResponseWriter, tenantID, email string) error {
	ok, retry := s.authLimiter.Allow(acctKey(tenantID, email))
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds()+0.5)))
		return apierror.RateLimited("account temporarily locked — retry later")
	}
	return nil
}
