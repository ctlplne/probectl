// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"

	googleuuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/httpbody"
	"github.com/ctlplne/probectl/internal/scim"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

var errSCIMReactivationCleanupUnavailable = errors.New("scim: credential cleanup required before reactivation")
var errSCIMLastActiveAdmin = errors.New("scim: last active administrator")

// auditSCIM records a SCIM provisioning action; the actor is the directory service.
func auditSCIM(ctx context.Context, sc tenancy.Scope, action, target string, data map[string]any) error {
	_, err := audit.TenantAppend(ctx, sc, "scim", action, target, data)
	return err
}

// isConflict reports whether a store error is a uniqueness/state conflict (→ SCIM 409).
func isConflict(err error) bool {
	var ae *apierror.Error
	return errors.As(err, &ae) && ae.Kind == apierror.KindConflict
}

// SCIM 2.0 endpoints (S31, F25). They are mounted OUTSIDE /v1 (an IdP provisioning
// surface, like the OTLP/change-ingest surfaces) and authenticate each request by
// a per-tenant SCIM bearer token — PRE-TENANT, like sessions/MCP. The token selects
// the tenant; all provisioning is then tenant-scoped (RLS). Deprovision (active=false
// or DELETE) revokes the user's sessions + tokens IMMEDIATELY (the S31 watch-out).
// Responses use the SCIM media type + the SCIM error envelope (IdPs are strict).

const (
	scimMaxBody = 1 << 20

	scimDefaultPageSize = 100
	scimMaxPageSize     = 200

	scimDefaultMaxUsersPerTenant  = 10000
	scimDefaultMaxGroupsPerTenant = 2000
	scimDefaultRatePerMin         = 600
)

var (
	errSCIMInvalidUserPatch = errors.New("control: invalid SCIM user patch")
	// errSCIMUnsupportedPatchPath maps a PATCH op whose path the server does not
	// implement to 400 invalidPath (AUTHZ-32: fail closed, never a silent 200).
	errSCIMUnsupportedPatchPath = errors.New("control: unsupported SCIM user patch path")
	errSCIMOutsideToken         = errors.New("control: the SCIM token does not manage this person's roles")
)

type scimRolesKey struct{}

// scimRoles is the role slugs the presented token may manage, or nil for every
// role.
func scimRoles(ctx context.Context) []string {
	roles, _ := ctx.Value(scimRolesKey{}).([]string)
	return roles
}

// scimManagesRole reports whether the token may see and change a role. A role
// it may not manage answers like one that is not there.
func scimManagesRole(ctx context.Context, role *store.Role) error {
	if roles := scimRoles(ctx); roles != nil && !slices.Contains(roles, role.Slug) {
		return apierror.NotFound("role not found")
	}
	return nil
}

// scimManagesUser refuses a limited token that would change someone who holds a
// role the token does not manage: whoever may rewrite an administrator's address
// may sign in as that administrator. The administrator role is locked first, as
// in every other change of who holds it.
func scimManagesUser(ctx context.Context, sc tenancy.Scope, userID string) error {
	roles := scimRoles(ctx)
	if roles == nil {
		return nil
	}
	if _, err := lockTenantAdminRole(ctx, sc); err != nil {
		return err
	}
	outside, err := (store.RoleBindings{}).HoldsRoleOutside(ctx, sc, userID, roles)
	if err == nil && outside {
		err = errSCIMOutsideToken
	}
	return err
}

// withSCIMControls overrides the built-in SCIM directory caps and token-scoped
// rate limit. Non-positive caps keep the hardened defaults; a non-positive rate
// disables the token bucket for test/dev profiles that need it.
func (s *Server) withSCIMControls(maxUsers, maxGroups, ratePerMin int) *Server {
	if maxUsers > 0 {
		s.scimMaxUsers = maxUsers
	}
	if maxGroups > 0 {
		s.scimMaxGroups = maxGroups
	}
	s.scimLimiter = newKeyLimiter(ratePerMin)
	return s
}

// scim wraps a SCIM handler with bearer→tenant resolution and SCIM-formatted
// errors, so the standard JSON error mapper never sees these routes.
func (s *Server) scim(fn func(w http.ResponseWriter, r *http.Request, tenantID string)) apiHandler {
	return func(w http.ResponseWriter, r *http.Request) error {
		tok := bearerToken(r)
		if tok == "" {
			writeSCIMError(w, http.StatusUnauthorized, "", "invalid or missing bearer token")
			return nil
		}
		tokenHash := crypto.Hash([]byte(tok))
		// AUTHZ-08: authenticate BEFORE rate-limiting, and key the limiter by the
		// resolved tenant. Keying by the raw (unauthenticated) token hash let a
		// flood of unknown tokens fill the shared bucket map, whose >4096 eviction
		// wipes the whole map and resets a legitimate tenant's throttle. Unknown
		// tokens now 401 at auth and never populate the map.
		tenantID, roles, err := s.scimTenant(r.Context(), tokenHash)
		if err != nil {
			writeSCIMError(w, http.StatusUnauthorized, "", "invalid or missing bearer token")
			return nil
		}
		if !s.scimLimiter.allow(tenantID) {
			w.Header().Set("Retry-After", "60")
			writeSCIMError(w, http.StatusTooManyRequests, "tooMany", "SCIM token rate limit exceeded")
			return nil
		}
		// AUTHZ-08: a suspended or offboarding tenant must not provision or
		// deprovision over SCIM, the same lifecycle gate the /v1 principal path,
		// MCP, and the webhook ingest paths enforce.
		if lerr := s.checkTenantLifecycle(r, tenantID); lerr != nil {
			status, detail := http.StatusForbidden, "tenant lifecycle forbids SCIM operations"
			var ae *apierror.Error
			if errors.As(lerr, &ae) {
				status, detail = httpStatus(ae.Kind), ae.Message
			}
			writeSCIMError(w, status, "", detail)
			return nil
		}
		fn(w, r.WithContext(context.WithValue(r.Context(), scimRolesKey{}, roles)), tenantID)
		return nil
	}
}

// scimTenant resolves the SCIM bearer token to its tenant and the roles it may
// manage (pre-tenant auth).
func (s *Server) scimTenant(ctx context.Context, tokenHash []byte) (string, []string, error) {
	if s.pool == nil {
		return "", nil, store.ErrInvalidScimToken
	}
	return store.NewScimTokens(s.pool).Authenticate(ctx, tokenHash)
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func scimBase(r *http.Request) string {
	scheme := "https"
	if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https" {
		scheme = "http"
	}
	return scheme + "://" + r.Host + "/scim/v2"
}

// inTenantID runs fn within a tenant scope resolved from an explicit id (the SCIM
// token's tenant), not a request principal.
func (s *Server) inTenantID(ctx context.Context, tenantID string, fn func(context.Context, tenancy.Scope) error) error {
	return tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), s.pool, fn)
}

// Lock the tenant's Administrator role before checking or changing active
// administrator access. All SCIM/directories paths use the same row lock, so
// two concurrent removals cannot each count the other as a surviving admin.
func lockTenantAdminRole(ctx context.Context, sc tenancy.Scope) (string, error) {
	var id string
	err := sc.Q.QueryRow(ctx,
		`SELECT id::text FROM roles WHERE tenant_id = $1 AND slug = $2 FOR UPDATE`,
		sc.Tenant.String(), directoryAdminRole).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func hasActiveTenantAdminExcept(ctx context.Context, sc tenancy.Scope, roleID, targetID string) (bool, error) {
	var other bool
	err := sc.Q.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM role_bindings b
		JOIN users u ON u.id = b.subject_id AND u.tenant_id = b.tenant_id
		WHERE b.tenant_id = $1 AND b.role_id = $2 AND b.subject_type = 'user'
		  AND b.scope_type = 'tenant' AND u.status = 'active'
		  AND ($3::text = '' OR u.id::text <> $3::text)
	)`, sc.Tenant.String(), roleID, targetID).Scan(&other)
	return other, err
}

func guardLastActiveTenantAdmin(ctx context.Context, sc tenancy.Scope, targetID string) error {
	roleID, err := lockTenantAdminRole(ctx, sc)
	if err != nil {
		return apierror.Unavailable("administrator state unavailable").Wrap(err)
	}
	if roleID == "" {
		return nil
	}
	var bound bool
	err = sc.Q.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM role_bindings WHERE tenant_id = $1 AND role_id = $2
		  AND subject_type = 'user' AND scope_type = 'tenant' AND subject_id = $3
	)`, sc.Tenant.String(), roleID, targetID).Scan(&bound)
	if err != nil {
		return apierror.Unavailable("administrator state unavailable").Wrap(err)
	}
	if !bound {
		return nil
	}
	other, err := hasActiveTenantAdminExcept(ctx, sc, roleID, targetID)
	if err != nil {
		return apierror.Unavailable("administrator state unavailable").Wrap(err)
	}
	if !other {
		return apierror.Conflict("cannot remove the last active administrator").Wrap(errSCIMLastActiveAdmin)
	}
	return nil
}

const scimOutsideTokenDetail = "this token cannot change someone who holds a role it does not manage"

// --- SCIM Users ---

func (s *Server) scimCreateUser(w http.ResponseWriter, r *http.Request, tenantID string) {
	var in scim.User
	if !decodeSCIM(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.UserName) == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "userName is required")
		return
	}
	var out *store.User
	err := s.inTenantID(r.Context(), tenantID, func(ctx context.Context, sc tenancy.Scope) error {
		u, e := store.Users{}.CreateSCIMLimited(ctx, sc, scimToUser(in), s.scimMaxUsers)
		if e != nil {
			return e
		}
		out = u
		return auditSCIM(ctx, sc, "directory.provision", u.ID, map[string]any{"user_name": u.UserName})
	})
	if err != nil {
		s.writeSCIMStoreError(w, err, "user")
		return
	}
	writeSCIM(w, http.StatusCreated, userToSCIM(*out, scimBase(r)))
}

func (s *Server) scimListUsers(w http.ResponseWriter, r *http.Request, tenantID string) {
	filter, err := scimUserFilter(r.URL.Query().Get("filter"))
	if err != nil {
		// AUTHZ-32: an unsupported filter is REJECTED, never silently widened to
		// a tenant-wide list (the old fail-open). docs/guardrails.md G7-5.
		writeSCIMError(w, http.StatusBadRequest, "invalidFilter", "unsupported SCIM filter")
		return
	}
	start, count := scimPage(r)
	base := scimBase(r)

	var resources []any
	total := 0
	err = s.inTenantID(r.Context(), tenantID, func(ctx context.Context, sc tenancy.Scope) error {
		users, n, e := store.Users{}.ListPage(ctx, sc, filter, start, count)
		if e != nil {
			return e
		}
		total = n
		for _, u := range users {
			resources = append(resources, userToSCIM(u, base))
		}
		return nil
	})
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "list users failed")
		return
	}
	writeSCIM(w, http.StatusOK, scim.NewList(resources, total, start, len(resources)))
}

func (s *Server) scimGetUser(w http.ResponseWriter, r *http.Request, tenantID string) {
	id := r.PathValue("id")
	var u *store.User
	if err := s.inTenantID(r.Context(), tenantID, func(ctx context.Context, sc tenancy.Scope) error {
		x, e := store.Users{}.Get(ctx, sc, id)
		u = x
		return e
	}); err != nil {
		writeSCIMError(w, http.StatusNotFound, "", "user not found")
		return
	}
	writeSCIM(w, http.StatusOK, userToSCIM(*u, scimBase(r)))
}

func (s *Server) scimPutUser(w http.ResponseWriter, r *http.Request, tenantID string) {
	id := r.PathValue("id")
	var in scim.User
	if !decodeSCIM(w, r, &in) {
		return
	}
	s.applyUserWrite(w, r, tenantID, id, func(_ *store.User) (store.User, error) {
		next := scimToUser(in)
		return next, nil
	})
}

func (s *Server) scimPatchUser(w http.ResponseWriter, r *http.Request, tenantID string) {
	id := r.PathValue("id")
	var patch scim.PatchOp
	if !decodeSCIM(w, r, &patch) {
		return
	}
	s.applyUserWrite(w, r, tenantID, id, func(cur *store.User) (store.User, error) {
		su := userToSCIM(*cur, scimBase(r))
		if err := scim.ApplyUserPatch(&su, patch.Operations); err != nil {
			// Do not wrap or log the parser error: it can contain the untrusted
			// PATCH value. Translate it to a fixed sentinel that maps to the
			// right generic SCIM error — invalidPath for an unsupported path,
			// invalidValue for everything else — echoing nothing (SEC-008).
			if errors.Is(err, scim.ErrUnsupportedPatchPath) {
				return store.User{}, errSCIMUnsupportedPatchPath
			}
			return store.User{}, errSCIMInvalidUserPatch
		}
		next := scimToUser(su)
		// SCIM has one inactive bit; the local directory also has a distinct
		// suspended operator hold. A metadata-only PATCH must preserve that
		// hold, while an explicit active=false deprovisions the user.
		if cur.Status == "suspended" && next.Status == "disabled" && !scimPatchSetsActive(patch.Operations) {
			next.Status = "suspended"
		}
		return next, nil
	})
}

func scimPatchSetsActive(ops []scim.PatchOperation) bool {
	for _, op := range ops {
		path := strings.TrimSpace(op.Path)
		if strings.EqualFold(path, "active") {
			return true
		}
		if path == "" {
			var attrs map[string]json.RawMessage
			if json.Unmarshal(op.Value, &attrs) == nil {
				if _, ok := attrs["active"]; ok {
					return true
				}
			}
		}
	}
	return false
}

// applyUserWrite loads the user, computes the next state via mutate and persists
// it. Deactivation revokes sessions and tokens after commit; reactivation first
// retries cleanup while the user is still inactive.
func (s *Server) applyUserWrite(
	w http.ResponseWriter,
	r *http.Request,
	tenantID, id string,
	mutate func(*store.User) (store.User, error),
) {
	var out *store.User
	deactivated := false
	err := s.inTenantID(r.Context(), tenantID, func(ctx context.Context, sc tenancy.Scope) error {
		cur, e := store.Users{}.Get(ctx, sc, id)
		if e != nil {
			return e
		}
		if e := scimManagesUser(ctx, sc, id); e != nil {
			return e
		}
		next, e := mutate(cur)
		if e != nil {
			return e
		}
		// A deprovision cleanup may have returned 503 after the directory
		// mutation committed. Before reactivation, retry cleanup while the user
		// is still inactive so a surviving credential cannot spring back to life.
		if cur.Status != "active" && next.Status == "active" {
			if e := s.revokeUserAccess(ctx, tenantID, id); e != nil {
				return errSCIMReactivationCleanupUnavailable
			}
		}
		if cur.Status == "active" && next.Status != "active" {
			if e := guardLastActiveTenantAdmin(ctx, sc, id); e != nil {
				return e
			}
		}
		u, e := store.Users{}.Update(ctx, sc, id, next)
		if e != nil {
			return e
		}
		out = u
		deactivated = u.Status != "active"
		action := "directory.update"
		if cur.Status != next.Status && next.Status == "disabled" {
			action = "directory.deprovision"
		}
		return auditSCIM(ctx, sc, action, u.ID, map[string]any{"active": !deactivated})
	})
	if err != nil {
		if errors.Is(err, errSCIMReactivationCleanupUnavailable) {
			writeSCIMError(w, http.StatusServiceUnavailable, "", "credential cleanup is unavailable; reactivation must retry")
			return
		}
		if errors.Is(err, errSCIMOutsideToken) {
			writeSCIMError(w, http.StatusForbidden, "", scimOutsideTokenDetail)
			return
		}
		if errors.Is(err, errSCIMUnsupportedPatchPath) {
			writeSCIMError(w, http.StatusBadRequest, "invalidPath", "unsupported PATCH path")
			return
		}
		if errors.Is(err, errSCIMInvalidUserPatch) {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", "invalid user PATCH value")
			return
		}
		if errors.Is(err, errSCIMLastActiveAdmin) {
			writeSCIMError(w, http.StatusConflict, "mutability", "cannot remove the last active administrator")
			return
		}
		if ae, ok := apierror.As(err); ok && ae.Kind == apierror.KindUnavailable {
			writeSCIMError(w, http.StatusServiceUnavailable, "", "administrator state unavailable; retry")
			return
		}
		s.writeSCIMStoreError(w, err, "user")
		return
	}
	if deactivated {
		if err := s.revokeUserAccess(r.Context(), tenantID, out.ID); err != nil {
			writeSCIMError(w, http.StatusServiceUnavailable, "", "deprovisioned user access cleanup is unavailable; retry")
			return
		}
	}
	writeSCIM(w, http.StatusOK, userToSCIM(*out, scimBase(r)))
}

func (s *Server) scimDeleteUser(w http.ResponseWriter, r *http.Request, tenantID string) {
	id := r.PathValue("id")
	if err := s.inTenantID(r.Context(), tenantID, func(ctx context.Context, sc tenancy.Scope) error {
		u, e := (store.Users{}).Get(ctx, sc, id)
		if e != nil {
			return e
		}
		if e := scimManagesUser(ctx, sc, id); e != nil {
			return e
		}
		if u.Status == "active" {
			if e := guardLastActiveTenantAdmin(ctx, sc, id); e != nil {
				return e
			}
		}
		if e := (store.Users{}).Delete(ctx, sc, id); e != nil {
			return e
		}
		return auditSCIM(ctx, sc, "directory.deprovision", id, map[string]any{"deleted": true})
	}); err != nil {
		if errors.Is(err, errSCIMOutsideToken) {
			writeSCIMError(w, http.StatusForbidden, "", scimOutsideTokenDetail)
			return
		}
		if errors.Is(err, errSCIMLastActiveAdmin) {
			writeSCIMError(w, http.StatusConflict, "mutability", "cannot remove the last active administrator")
			return
		}
		if ae, ok := apierror.As(err); ok && ae.Kind == apierror.KindUnavailable {
			writeSCIMError(w, http.StatusServiceUnavailable, "", "administrator state unavailable; retry")
			return
		}
		writeSCIMError(w, http.StatusNotFound, "", "user not found")
		return
	}
	if err := s.revokeUserAccess(r.Context(), tenantID, id); err != nil {
		writeSCIMError(w, http.StatusServiceUnavailable, "", "deprovisioned user access cleanup is unavailable; retry")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// revokeUserAccess is the immediate-revocation path: a deprovisioned user's
// sessions and bearer tokens are killed at once. An inactive directory user is
// also rejected at principal lookup if this cleanup fails. Returning a 503 to
// SCIM keeps the IdP's retry path open instead of claiming success.
func (s *Server) revokeUserAccess(ctx context.Context, tenantID, userID string) error {
	return revokeUserAccessWith(ctx, tenantID, userID,
		store.NewSessions(s.pool).DeleteAllForUser,
		store.NewMCPTokens(s.pool).RevokeForUser,
		s.log)
}

func revokeUserAccessWith(ctx context.Context, tenantID, userID string,
	deleteSessions func(context.Context, string, string) (int64, error),
	revokeTokens func(context.Context, string, string) error,
	log *slog.Logger,
) error {
	var cleanupErr error
	if n, err := deleteSessions(ctx, tenantID, userID); err != nil {
		log.Warn("revoke sessions on deprovision failed", "error", err, "user", userID)
		cleanupErr = errors.Join(cleanupErr, err)
	} else if n > 0 {
		log.Info("revoked sessions on deprovision", "user", userID, "tenant_id", tenantID, "count", n)
	}
	if err := revokeTokens(ctx, tenantID, userID); err != nil {
		log.Warn("revoke mcp tokens on deprovision failed", "error", err, "user", userID)
		cleanupErr = errors.Join(cleanupErr, err)
	}
	return cleanupErr
}

// --- SCIM Groups (mapped to roles; members = role bindings) ---

func validSCIMMemberID(id string) bool {
	_, err := googleuuid.Parse(id)
	return err == nil
}

func validSCIMMemberIDs(ids []string) bool {
	for _, id := range ids {
		if !validSCIMMemberID(id) {
			return false
		}
	}
	return true
}

func (s *Server) scimCreateGroup(w http.ResponseWriter, r *http.Request, tenantID string) {
	if scimRoles(r.Context()) != nil {
		writeSCIMError(w, http.StatusForbidden, "", "this token manages the roles it was given and cannot create groups")
		return
	}
	var in scim.Group
	if !decodeSCIM(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.DisplayName) == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName is required")
		return
	}
	for _, member := range in.Members {
		if !validSCIMMemberID(member.Value) {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", "group member id must be a UUID")
			return
		}
	}
	var role *store.Role
	err := s.inTenantID(r.Context(), tenantID, func(ctx context.Context, sc tenancy.Scope) error {
		role0, e := store.Roles{}.CreateLimited(ctx, sc, slugify(in.DisplayName), in.DisplayName, "SCIM group", s.scimMaxGroups)
		if e != nil {
			return e
		}
		role = role0
		// The exact separation-of-duty group is the supported provisioning
		// surface for future pooled and physically siloed tenants. This runs
		// inside the tenant-scoped transaction, so the permission cannot land
		// in another tenant's routed role table.
		if role.Slug == "ir-investigator" {
			if e := (store.Roles{}).AddPermission(
				ctx,
				sc,
				role.ID,
				permIRInvestigate,
			); e != nil {
				return e
			}
		}
		for _, m := range in.Members {
			if e := (store.RoleBindings{}).Bind(ctx, sc, "user", m.Value, role.ID); e != nil {
				return e
			}
		}
		return auditSCIM(ctx, sc, "directory.group_create", role.ID, map[string]any{"display": in.DisplayName})
	})
	if err != nil {
		s.writeSCIMStoreError(w, err, "group")
		return
	}
	writeSCIM(w, http.StatusCreated, s.groupToSCIM(r, tenantID, *role))
}

func (s *Server) scimListGroups(w http.ResponseWriter, r *http.Request, tenantID string) {
	// DPR-041: ServiceProviderConfig advertises filtering, and an IdP looks a
	// group up by `displayName eq "…"` before it binds members — answering
	// with every role bound users to whichever role came first. AUTHZ-32: an
	// unsupported filter is rejected, never silently widened to the full list.
	filter, err := scimGroupFilter(r.URL.Query().Get("filter"))
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidFilter", "unsupported SCIM filter")
		return
	}
	start, count := scimPage(r)
	var resources []any
	total := 0
	err = s.inTenantID(r.Context(), tenantID, func(ctx context.Context, sc tenancy.Scope) error {
		roles, n, e := store.Roles{}.ListPageFiltered(ctx, sc, filter, scimRoles(ctx), start, count)
		if e != nil {
			return e
		}
		total = n
		for _, role := range roles {
			resources = append(resources, s.groupToSCIMScoped(ctx, sc, r, role))
		}
		return nil
	})
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "list groups failed")
		return
	}
	writeSCIM(w, http.StatusOK, scim.NewList(resources, total, start, len(resources)))
}

func (s *Server) scimGetGroup(w http.ResponseWriter, r *http.Request, tenantID string) {
	id := r.PathValue("id")
	var g scim.Group
	if err := s.inTenantID(r.Context(), tenantID, func(ctx context.Context, sc tenancy.Scope) error {
		role, e := store.Roles{}.Get(ctx, sc, id)
		if e == nil {
			e = scimManagesRole(ctx, role)
		}
		if e != nil {
			return e
		}
		g = s.groupToSCIMScoped(ctx, sc, r, *role)
		return nil
	}); err != nil {
		writeSCIMError(w, http.StatusNotFound, "", "group not found")
		return
	}
	writeSCIM(w, http.StatusOK, g)
}

func (s *Server) scimPatchGroup(w http.ResponseWriter, r *http.Request, tenantID string) {
	id := r.PathValue("id")
	var patch scim.PatchOp
	if !decodeSCIM(w, r, &patch) {
		return
	}
	gp, err := scim.ParseGroupPatch(patch.Operations)
	if err != nil {
		scimType := "invalidPath"
		if errors.Is(err, scim.ErrInvalidPatchValue) {
			scimType = "invalidValue"
		}
		writeSCIMError(w, http.StatusBadRequest, scimType, "unsupported or invalid group PATCH")
		return
	}
	if gp.DisplayName != nil && strings.TrimSpace(*gp.DisplayName) == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName must not be empty")
		return
	}
	if !validSCIMMemberIDs(gp.Add) || !validSCIMMemberIDs(gp.Remove) ||
		(gp.ReplaceAll != nil && !validSCIMMemberIDs(*gp.ReplaceAll)) {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "group member id must be a UUID")
		return
	}
	var g scim.Group
	err = s.inTenantID(r.Context(), tenantID, func(ctx context.Context, sc tenancy.Scope) error {
		role, e := store.Roles{}.Get(ctx, sc, id)
		if e == nil {
			e = scimManagesRole(ctx, role)
		}
		if e != nil {
			return e
		}
		if role.IsSystem && role.Slug == directoryAdminRole {
			if _, e := lockTenantAdminRole(ctx, sc); e != nil {
				return e
			}
		}
		// The whole PATCH runs inside this one transaction, and every write
		// below propagates its error: the first failure returns, the
		// transaction rolls back EVERYTHING in the request, and the IdP gets
		// a real error to retry — never a 200 over a half-applied sync.
		if gp.DisplayName != nil {
			renamed, e := (store.Roles{}).Rename(ctx, sc, role.ID, strings.TrimSpace(*gp.DisplayName))
			if e != nil {
				return e
			}
			role = renamed
		}
		if gp.ReplaceAll != nil {
			cur, e := store.RoleBindings{}.MembersOfRole(ctx, sc, role.ID)
			if e != nil {
				return e
			}
			for _, m := range cur {
				if e := (store.RoleBindings{}).Unbind(ctx, sc, "user", m, role.ID); e != nil {
					return e
				}
			}
			for _, m := range *gp.ReplaceAll {
				if e := (store.RoleBindings{}).Bind(ctx, sc, "user", m, role.ID); e != nil {
					return e
				}
			}
		}
		// AUTHZ-32 / RFC 7644: a valueless `remove` on members unbinds EVERY
		// current member — not the old silent no-op that answered 200 while the
		// members stayed bound.
		if gp.RemoveAll {
			cur, e := store.RoleBindings{}.MembersOfRole(ctx, sc, role.ID)
			if e != nil {
				return e
			}
			for _, m := range cur {
				if e := (store.RoleBindings{}).Unbind(ctx, sc, "user", m, role.ID); e != nil {
					return e
				}
			}
		}
		for _, m := range gp.Add {
			if e := (store.RoleBindings{}).Bind(ctx, sc, "user", m, role.ID); e != nil {
				return e
			}
		}
		for _, m := range gp.Remove {
			if e := (store.RoleBindings{}).Unbind(ctx, sc, "user", m, role.ID); e != nil {
				return e
			}
		}
		// AUTHZ-08: a SCIM sync must leave an active tenant administrator.
		// Inactive members do not preserve access. Re-check after the changes
		// while holding the admin role lock, so a conflicting write rolls back.
		if role.IsSystem && role.Slug == directoryAdminRole {
			remaining, e := hasActiveTenantAdminExcept(ctx, sc, role.ID, "")
			if e != nil {
				return e
			}
			if !remaining {
				return apierror.Conflict("cannot remove the last active administrator")
			}
		}
		g = s.groupToSCIMScoped(ctx, sc, r, *role)
		return auditSCIM(ctx, sc, "directory.group_update", role.ID, map[string]any{
			"added": len(gp.Add), "removed": len(gp.Remove),
			"removed_all": gp.RemoveAll, "renamed": gp.DisplayName != nil,
		})
	})
	if err != nil {
		var ae *apierror.Error
		if errors.As(err, &ae) && ae.Kind == apierror.KindNotFound {
			writeSCIMError(w, http.StatusNotFound, "", "group not found")
			return
		}
		if errors.As(err, &ae) && ae.Kind == apierror.KindValidation {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", "invalid group attributes; no changes were applied")
			return
		}
		// AUTHZ-08: a last-administrator conflict is a 409, not a 500.
		if isConflict(err) {
			writeSCIMError(w, http.StatusConflict, "mutability", "cannot remove the last administrator")
			return
		}
		// A failed sync must look failed: the transaction rolled back, so
		// nothing was applied — tell the IdP so it retries. Pre-fix, every
		// error here (including write failures) masqueraded as 404 after
		// silently keeping whatever half of the PATCH had "succeeded".
		writeSCIMError(w, http.StatusInternalServerError, "", "directory update failed; no changes were applied")
		return
	}
	writeSCIM(w, http.StatusOK, g)
}

func (s *Server) scimDeleteGroup(w http.ResponseWriter, r *http.Request, tenantID string) {
	id := r.PathValue("id")
	if err := s.inTenantID(r.Context(), tenantID, func(ctx context.Context, sc tenancy.Scope) error {
		role, e := (store.Roles{}).Get(ctx, sc, id)
		if e == nil {
			e = scimManagesRole(ctx, role)
		}
		if e != nil {
			return e
		}
		// AUTHZ-08: a system group (Administrator and the other seeded roles)
		// cannot be deleted. store.Roles.Delete silently affects zero rows for a
		// system role (WHERE is_system = false) and returns nil, so the handler
		// answered 204 and wrote a bogus directory.group_delete audit row over a
		// group that still exists. Refuse BEFORE deleting or auditing.
		if role.IsSystem {
			return apierror.Conflict("system groups cannot be deleted")
		}
		if e := (store.Roles{}).Delete(ctx, sc, id); e != nil {
			return e
		}
		return auditSCIM(ctx, sc, "directory.group_delete", id, nil)
	}); err != nil {
		if isConflict(err) {
			writeSCIMError(w, http.StatusConflict, "mutability", "system groups cannot be deleted")
			return
		}
		writeSCIMError(w, http.StatusNotFound, "", "group not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) groupToSCIM(r *http.Request, tenantID string, role store.Role) scim.Group {
	var g scim.Group
	if err := s.inTenantID(r.Context(), tenantID, func(ctx context.Context, sc tenancy.Scope) error {
		g = s.groupToSCIMScoped(ctx, sc, r, role)
		return nil
	}); err != nil {
		// CODE-002: a scope-setup fault means group membership couldn't be
		// resolved — log it (the response would otherwise omit members silently).
		s.log.Warn("groupToSCIM: tenant scope failed", "tenant_id", tenantID, "role_id", role.ID, "error", err.Error())
	}
	return g
}

func (s *Server) groupToSCIMScoped(ctx context.Context, sc tenancy.Scope, r *http.Request, role store.Role) scim.Group {
	members, _ := store.RoleBindings{}.MembersOfRole(ctx, sc, role.ID)
	g := scim.Group{
		Schemas: []string{scim.SchemaGroup}, ID: role.ID, DisplayName: role.Name,
		Meta: &scim.Meta{ResourceType: "Group", Location: scimBase(r) + "/Groups/" + role.ID},
	}
	for _, m := range members {
		g.Members = append(g.Members, scim.Member{Value: m, Ref: scimBase(r) + "/Users/" + m})
	}
	return g
}

// --- discovery ---

func (s *Server) scimServiceProviderConfig(w http.ResponseWriter, _ *http.Request, _ string) {
	writeSCIM(w, http.StatusOK, map[string]any{
		"schemas":               []string{scim.SchemaSPConfig},
		"patch":                 map[string]any{"supported": true},
		"bulk":                  map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":                map[string]any{"supported": true, "maxResults": scimMaxPageSize},
		"changePassword":        map[string]any{"supported": false},
		"sort":                  map[string]any{"supported": false},
		"etag":                  map[string]any{"supported": false},
		"authenticationSchemes": []any{map[string]any{"type": "oauthbearertoken", "name": "OAuth Bearer Token", "description": "Per-tenant SCIM bearer token"}},
	})
}

// --- helpers: SCIM <-> store mapping + IO ---

func userToSCIM(u store.User, base string) scim.User {
	su := scim.User{
		Schemas: []string{scim.SchemaUser}, ID: u.ID, ExternalID: u.ExternalID,
		UserName: u.UserName, DisplayName: u.DisplayName, Active: u.Status == "active",
		Meta: &scim.Meta{ResourceType: "User", Created: ptr(u.CreatedAt), LastModified: ptr(u.UpdatedAt), Location: base + "/Users/" + u.ID},
	}
	if su.UserName == "" {
		su.UserName = u.Email
	}
	if u.Email != "" {
		su.Emails = []scim.Email{{Value: u.Email, Primary: true}}
	}
	if u.DisplayName != "" {
		su.Name = &scim.Name{Formatted: u.DisplayName}
	}
	if dept := u.Attributes["department"]; dept != "" {
		su.Enterprise = &scim.Enterprise{Department: dept}
	}
	return su
}

func scimToUser(su scim.User) store.User {
	u := store.User{
		ExternalID: su.ExternalID, UserName: su.UserName, DisplayName: su.DisplayName,
		Email: su.PrimaryEmail(), Status: statusFromActive(su.Active), Attributes: map[string]string{},
	}
	if u.Email == "" {
		u.Email = su.UserName // SCIM userName is frequently the email
	}
	if u.DisplayName == "" && su.Name != nil {
		u.DisplayName = su.Name.Formatted
	}
	if su.Enterprise != nil && su.Enterprise.Department != "" {
		u.Attributes["department"] = su.Enterprise.Department
	}
	return u
}

func statusFromActive(active bool) string {
	if active {
		return "active"
	}
	return "disabled"
}

func decodeSCIM(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := httpbody.DecodeHTTPJSON(w, r, scimMaxBody, dst); err != nil {
		if errors.Is(err, httpbody.ErrTooLarge) {
			writeSCIMError(w, http.StatusRequestEntityTooLarge, "tooLarge", "SCIM body exceeds size cap")
			return false
		}
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "malformed SCIM body")
		return false
	}
	return true
}

func writeSCIM(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", scim.ContentType)
	w.WriteHeader(status)
	if body != nil {
		_ = json.NewEncoder(w).Encode(body)
	}
}

func writeSCIMError(w http.ResponseWriter, status int, scimType, detail string) {
	w.Header().Set("Content-Type", scim.ContentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(scim.NewError(status, scimType, detail))
}

// writeSCIMStoreError maps a store write error to a SCIM error (a uniqueness
// violation becomes 409). SEC-008: the response is GENERIC — internal store
// error text is logged server-side only, never echoed to the IdP client.
func (s *Server) writeSCIMStoreError(w http.ResponseWriter, err error, resource string) {
	// RFC 7644 §3.12: an id that does not exist in this tenant — never created,
	// deleted, or another tenant's (row-level security hides it) — is a 404.
	// An IdP reads a 400 as a permanent schema error and stops syncing; a 404
	// tells it the resource is gone.
	if ae, ok := apierror.As(err); ok && ae.Kind == apierror.KindNotFound {
		writeSCIMError(w, http.StatusNotFound, "", resource+" not found")
		return
	}
	if ae, ok := apierror.As(err); ok && ae.Code == string(apierror.CodeQuotaExceeded) {
		writeSCIMError(w, http.StatusConflict, "tooMany", resource+" limit reached")
		return
	}
	if ae, ok := apierror.As(err); ok && ae.Kind == apierror.KindRateLimited {
		writeSCIMError(w, http.StatusTooManyRequests, "tooMany", resource+" rate limit exceeded")
		return
	}
	if isConflict(err) {
		writeSCIMError(w, http.StatusConflict, "uniqueness", resource+" already exists")
		return
	}
	s.log.Warn("scim store error (returned generic)", "resource", resource, "error", err.Error())
	writeSCIMError(w, http.StatusBadRequest, "invalidValue", "invalid "+resource+" attributes")
}

func scimPage(r *http.Request) (int, int) {
	start := atoiDefault(r.URL.Query().Get("startIndex"), 1)
	if start < 1 {
		start = 1
	}
	count := atoiDefault(r.URL.Query().Get("count"), scimDefaultPageSize)
	switch {
	case count < 0:
		count = scimDefaultPageSize
	case count > scimMaxPageSize:
		count = scimMaxPageSize
	}
	return start, count
}

// errSCIMUnsupportedFilter marks a SCIM query filter the server does not
// implement. The list handlers map it to 400 invalidFilter so an unsupported
// filter fails closed instead of listing every resource in the tenant.
var errSCIMUnsupportedFilter = errors.New("control: unsupported SCIM filter")

// scimUserFilter resolves the SCIM Users `filter` query to a typed store filter.
// An empty filter lists every user; `userName eq "…"` and `externalId eq "…"`
// are the supported exact-match filters; anything else is rejected (AUTHZ-32).
func scimUserFilter(raw string) (store.UserFilter, error) {
	attr, val, err := scimParseEqFilter(raw, "username", "externalid")
	if err != nil {
		return store.UserFilter{}, err
	}
	switch attr {
	case "username":
		return store.UserFilter{UserName: val}, nil
	case "externalid":
		return store.UserFilter{ExternalID: val}, nil
	default: // empty filter → list all
		return store.UserFilter{}, nil
	}
}

// scimGroupFilter resolves the SCIM Groups `filter` query to the role-name
// filter. Only `displayName eq "…"` is supported; anything else is rejected.
func scimGroupFilter(raw string) (string, error) {
	_, val, err := scimParseEqFilter(raw, "displayname")
	if err != nil {
		return "", err
	}
	return val, nil
}

// scimParseEqFilter parses a SCIM filter restricted to a single
// `<attr> eq "value"` term for one of the allowed (lower-cased) attributes. An
// empty filter returns ("","",nil) — "no filter, list all". Anything else — an
// unknown attribute, a non-eq operator, a compound and/or expression, or a
// malformed term — returns errSCIMUnsupportedFilter so the caller fails closed.
func scimParseEqFilter(raw string, allowed ...string) (string, string, error) {
	f := strings.TrimSpace(raw)
	if f == "" {
		return "", "", nil
	}
	for _, attr := range allowed {
		prefix := attr + " eq "
		if len(f) >= len(prefix) && strings.EqualFold(f[:len(prefix)], prefix) {
			val, ok := parseQuotedSCIMValue(f[len(prefix):])
			// Empty is the store's sentinel for "no filter". An explicitly
			// quoted empty value must not widen this request to every row.
			if !ok || val == "" {
				return "", "", errSCIMUnsupportedFilter
			}
			return attr, val, nil
		}
	}
	return "", "", errSCIMUnsupportedFilter
}

// parseQuotedSCIMValue requires rest to be exactly one double-quoted string with
// no trailing tokens, so `… eq "a" or … eq "b"` is rejected rather than
// half-applied against only the first term.
func parseQuotedSCIMValue(rest string) (string, bool) {
	rest = strings.TrimSpace(rest)
	if len(rest) < 2 || rest[0] != '"' || rest[len(rest)-1] != '"' {
		return "", false
	}
	inner := rest[1 : len(rest)-1]
	if strings.Contains(inner, `"`) { // embedded quote → compound/malformed
		return "", false
	}
	return inner, true
}

func atoiDefault(s string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return n
	}
	return def
}

func slugify(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '_':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "group"
	}
	return out
}

func ptr[T any](v T) *T { return &v }
