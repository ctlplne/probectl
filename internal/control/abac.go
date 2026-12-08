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
	"strconv"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// abacCache caches each tenant's ABAC policies for a short TTL so the per-request
// permission check (S31) doesn't hit Postgres on every call. Policy CRUD
// invalidates the tenant's entry; deprovision revocation does NOT depend on this
// cache (it deletes sessions directly), so a deprovisioned user is locked out at
// once regardless of the TTL.
type abacCache struct {
	mu   sync.Mutex
	pool *pgxpool.Pool
	ttl  time.Duration
	data map[string]abacEntry
	// generations is the correctness half: invalidation bumps a tenant's
	// generation, so a load begun before a committed policy change can never
	// publish afterward. singleflight cannot express that — it dedups, it does
	// not know when its result went stale — so the two compose rather than one
	// replacing the other.
	generations map[string]uint64
	// fill is the DEDUP half, and is the sanctioned idiom rather than a
	// hand-rolled one (docs/development.md, "Concurrency idioms"): concurrent
	// misses for one tenant share a single store read instead of each opening
	// its own tenant-scoped transaction. On a cold cache under load that is the
	// difference between one query and one query per in-flight request.
	fill singleflight.Group
	load func(context.Context, string) ([]auth.Policy, error)
}

type abacEntry struct {
	policies []auth.Policy
	expiry   time.Time
}

func newABACCache(pool *pgxpool.Pool) *abacCache {
	cache := &abacCache{
		pool:        pool,
		ttl:         30 * time.Second,
		data:        map[string]abacEntry{},
		generations: map[string]uint64{},
	}
	cache.load = cache.loadFromStore
	return cache
}

const abacLoadAttempts = 2

// abacLoadTimeout bounds the shared fill. The fill runs on a context DETACHED
// from the leader's request: with singleflight the first caller's cancellation
// would otherwise fail every waiter closed, turning one client hanging up into
// a burst of refused authorizations. Detaching needs a ceiling of its own so a
// stuck database cannot pin the tenant's singleflight key indefinitely.
const abacLoadTimeout = 5 * time.Second

var errABACInvalidatedDuringLoad = errors.New("ABAC policy cache invalidated during refresh")

// policies returns a tenant's ABAC policies, loading + caching on a miss. Any
// load failure is returned to the authorization caller so it can fail closed.
// An entry is authoritative only until its expiry; serving it after a failed
// refresh could preserve an allow after another replica installed a deny. Each
// fill is also generation-bound: invalidation increments the tenant generation,
// so a load begun before a committed policy change can never publish afterward.
func (c *abacCache) policies(ctx context.Context, tenantID string) ([]auth.Policy, error) {
	if c == nil {
		return nil, nil
	}
	load := c.load
	if load == nil {
		if c.pool == nil {
			return nil, nil
		}
		load = c.loadFromStore
	}

	if pols, ok := c.fresh(tenantID); ok {
		return pols, nil
	}
	// One store read per tenant, shared by every concurrent miss. The result is
	// NOT cached by singleflight: an error is returned to each waiter (fail
	// closed) and the next request retries.
	v, err, _ := c.fill.Do(tenantID, func() (any, error) {
		fillCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abacLoadTimeout)
		defer cancel()
		return c.fillOnce(fillCtx, tenantID, load)
	})
	if err != nil {
		return nil, err
	}
	pols, _ := v.([]auth.Policy)
	return pols, nil
}

// fresh returns a tenant's policies when the cached entry is still
// authoritative.
func (c *abacCache) fresh(tenantID string) ([]auth.Policy, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.data[tenantID]
	if ok && time.Now().Before(e.expiry) {
		return e.policies, true
	}
	return nil, false
}

// fillOnce is the body singleflight shares: load, then publish only if the
// tenant's generation did not move while the read was in flight.
func (c *abacCache) fillOnce(ctx context.Context, tenantID string, load func(context.Context, string) ([]auth.Policy, error)) ([]auth.Policy, error) {
	for attempt := 0; attempt < abacLoadAttempts; attempt++ {
		c.mu.Lock()
		e, ok := c.data[tenantID]
		generation := c.generations[tenantID]
		c.mu.Unlock()
		if ok && time.Now().Before(e.expiry) {
			return e.policies, nil
		}

		pols, loadErr := load(ctx, tenantID)
		if loadErr != nil {
			// CODE-002: a transient scope-setup/query fault must NOT be cached as
			// "no policies" — that would poison the cache for the whole TTL and
			// silently widen access (an empty policy set). An expired entry is not a
			// safe fallback either: another replica may have installed a new deny
			// since it was loaded. Surface every refresh failure so authorization
			// refuses the request. tenancy.InTenant sets the scope BEFORE running fn,
			// so a setup failure cannot leak another tenant's rows (fail closed).
			logging.FromContext(ctx).Warn("ABAC policy refresh failed; refusing expired policy state",
				"tenant_id", tenantID, "error", loadErr.Error())
			return nil, loadErr
		}

		c.mu.Lock()
		if c.generations[tenantID] != generation {
			// A committed mutation invalidated this tenant while the store read
			// was in flight. Discard the obsolete snapshot and retry from the new
			// generation; it must never receive a fresh authoritative TTL.
			c.mu.Unlock()
			continue
		}
		if c.data == nil {
			c.data = map[string]abacEntry{}
		}
		c.data[tenantID] = abacEntry{policies: pols, expiry: time.Now().Add(c.ttl)}
		c.mu.Unlock()
		return pols, nil
	}

	// Repeated policy churn won both bounded publication attempts. Authorization
	// must fail closed instead of spinning indefinitely or accepting any snapshot.
	return nil, errABACInvalidatedDuringLoad
}

func (c *abacCache) loadFromStore(ctx context.Context, tenantID string) ([]auth.Policy, error) {
	if c.pool == nil {
		return nil, nil
	}
	var pols []auth.Policy
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), c.pool, func(ctx context.Context, sc tenancy.Scope) error {
		p, err := store.ABACPolicies{}.List(ctx, sc)
		if err == nil {
			pols = p
		}
		return err
	})
	return pols, err
}

func (c *abacCache) invalidate(tenantID string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.generations == nil {
		c.generations = map[string]uint64{}
	}
	c.generations[tenantID]++
	delete(c.data, tenantID)
	c.mu.Unlock()
}

// decide is the control plane's single authorization door (S-6357f747): it
// loads the tenant's ABAC policies FAIL CLOSED (a load failure is an error,
// never RBAC-only access) and evaluates the documented order — tenant
// boundary, then RBAC per mode, then ABAC deny — through auth.Decide, the one
// evaluator every surface shares. Route middleware, Explorer sources, canary
// overrides, IR attribution, incident sharing, onboarding checks and
// authoring extras all pass here; the authz-chokepoint gate bans new direct
// uses of the underlying evaluation primitives outside this file.
func (s *Server) decide(ctx context.Context, p *auth.Principal, perm string, mode auth.RBACCheck, resource map[string]string) (auth.DecisionReason, error) {
	if loaded, ok := ctx.Value(loadedUserAuthorizationKey{}).(*loadedUserAuthorization); ok {
		bound, boundOK := tenancy.FromContext(ctx)
		if loaded == nil || loaded.current == nil || loaded.ceiling == nil || p == nil || !boundOK ||
			loaded.userID == "" || bound.String() != loaded.tenantID || p.TenantID != loaded.tenantID || p.UserID != loaded.userID ||
			loaded.ceiling.TenantID != loaded.tenantID || loaded.ceiling.UserID != loaded.userID ||
			loaded.current.TenantID != loaded.tenantID || loaded.current.UserID != loaded.userID {
			return auth.DecisionTenantBoundary, apierror.Forbidden("current authorization scope does not match the caller")
		}
		// Earlier preverification cannot establish either newly loaded roles
		// or the separate originating credential's tenant-wide source grant.
		if mode == auth.RBACPreverified {
			mode = auth.RBACGlobal
		}
		decision, err := s.decideLoaded(ctx, p, perm, mode, resource, loaded.policies)
		if err != nil || decision != auth.DecisionAllowed {
			return decision, err
		}
		decision, err = s.decideLoaded(ctx, loaded.current, perm, mode, resource, loaded.policies)
		if err != nil || decision != auth.DecisionAllowed {
			return decision, err
		}
		return s.decideLoaded(ctx, loaded.ceiling, perm, mode, resource, loaded.policies)
	}
	var policies []auth.Policy
	if s.abac != nil && p != nil {
		loaded, err := s.abac.policies(ctx, p.TenantID)
		if err != nil {
			return auth.DecisionPolicyDeny, apierror.Unavailable("authorization policy is temporarily unavailable").Wrap(err)
		}
		policies = loaded
	}
	return s.decideLoaded(ctx, p, perm, mode, resource, policies)
}

// decideLoaded is the same decision and denial-audit door for policies already
// loaded fail-closed with current user grants in one tenant RLS snapshot. It
// does not load or cache a second, potentially different policy revision.
func (s *Server) decideLoaded(ctx context.Context, p *auth.Principal, perm string, mode auth.RBACCheck, resource map[string]string, policies []auth.Policy) (auth.DecisionReason, error) {
	if err := ctx.Err(); err != nil {
		return auth.DecisionPolicyDeny, err
	}
	reason := auth.Decide(p, perm, mode, policies, resource)
	if reason == auth.DecisionPolicyDeny {
		// Every ABAC denial is audited (docs/guardrails.md G7-5, G7-7 — the
		// promise in docs/scim-abac.md): emit it HERE, inside the one chokepoint,
		// so a deny is recorded no matter which caller reached the decision — not
		// only s.authorize but the hierarchy listing, Explorer, IR attribution,
		// incident sharing and onboarding checks that call decide directly. The
		// append is deduplicated per tenant/user/permission window and never
		// alters the decision.
		s.auditABACDenial(ctx, p, perm)
	}
	return reason, nil
}

// authorize is decide with the standard error mapping for handlers that need
// no per-layer copy: 401 unauthenticated, 403 with the layer's phrasing.
func (s *Server) authorize(ctx context.Context, p *auth.Principal, perm string, mode auth.RBACCheck, resource map[string]string) error {
	reason, err := s.decide(ctx, p, perm, mode, resource)
	if err != nil {
		return err
	}
	switch reason {
	case auth.DecisionAllowed:
		if capture, ok := ctx.Value(clientReportAccessKey{}).(*clientReportAccessCapture); ok {
			return capture.record(p, perm, mode, resource)
		}
		return nil
	case auth.DecisionUnauthenticated:
		return apierror.Unauthorized("authentication required")
	case auth.DecisionTenantBoundary:
		return apierror.Forbidden("resource belongs to another tenant")
	case auth.DecisionRBAC:
		return apierror.Forbidden("missing permission: " + perm)
	default:
		// decide already audited the deny (the single emission point); authorize
		// only maps it to the handler's 403.
		return apierror.Forbidden("denied by an attribute policy: " + perm)
	}
}

// abacDenialWindow is how long one tenant/user/permission denial stays
// represented by a single audit row, across every replica.
const abacDenialWindow = time.Minute

// auditABACDenial (DPR-043) records that an attribute policy stopped an
// otherwise-authorized action on the tenant's tamper-evident stream — the one
// event a deny policy exists to produce, and what the audit page and the SIEM
// feed need to show. It never changes the caller's 403: an append failure is
// logged, and repeats inside abacDenialWindow are folded into the first row.
func (s *Server) auditABACDenial(ctx context.Context, p *auth.Principal, perm string) {
	if record, ok := ctx.Value(scopedABACDenialKey{}).(*scopedABACDenialRecord); ok {
		if record.principal == nil && p != nil {
			record.principal, record.permission = auth.ClonePrincipal(p), perm
		}
		return
	}
	if s == nil || s.pool == nil || p == nil || p.TenantID == "" {
		return
	}
	key := p.TenantID + "|" + p.UserID + "|" + perm
	now := time.Now()
	// Fast path: this replica already recorded the denial inside the window.
	if last, ok := s.abacDenials.Load(key); ok && now.Sub(last.(time.Time)) < abacDenialWindow {
		return
	}
	actor := p.Email
	if actor == "" {
		actor = p.UserID
	}
	err := s.inTenantID(ctx, p.TenantID, func(ctx context.Context, sc tenancy.Scope) error {
		// Cluster-wide check: another replica may have recorded it already
		// (the window is one row per tenant/user/permission, not per pod).
		var last time.Time
		err := sc.Q.QueryRow(ctx,
			`SELECT created_at FROM audit_events
			  WHERE action = 'abac.denied' AND actor = $1 AND target = $2
			  ORDER BY seq DESC LIMIT 1`, actor, perm).Scan(&last)
		if err == nil && now.Sub(last) < abacDenialWindow {
			s.abacDenials.Store(key, last)
			return nil
		}
		s.abacDenials.Store(key, now)
		_, err = audit.TenantAppend(ctx, sc, actor, "abac.denied", perm, map[string]any{
			"permission": perm, "user_id": p.UserID, "window": abacDenialWindow.String(),
		})
		return err
	})
	if err != nil {
		// Context logger (never nil), consistent with the policy-refresh path
		// above and robust when the Server was built without an injected logger.
		logging.FromContext(ctx).Warn("failed to audit ABAC denial", "tenant_id", p.TenantID, "permission", perm, "error", err.Error())
	}
}

// --- /v1/abac/policies admin (the ABAC policy model contract) ---

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) error {
	var out []auth.Policy
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		p, e := store.ABACPolicies{}.ListAdminPage(ctx, sc, 500)
		out = p
		return e
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

// validatePolicyResourceKeys rejects a policy carrying resource attributes that
// no route ever supplies for its permission, so a resource-scoped deny can never
// be silently unenforced (docs/guardrails.md G7-5). The tenant-boundary key is
// supplied on every resource path; org/team/project are only ever attached by
// hierarchy reads and child creation (hierarchyapi.go), while evaluating a hierarchy
// permission. Entity keys are supplied on context-bound entity routes from a
// forced-RLS context row. attrsSubset can never match a key the request does not carry, so
// any other resource key would make the policy dead weight — a deny that looks
// enforced but is not. Reject it at creation (422) rather than accept a lie.
func validatePolicyResourceKeys(p auth.Policy) error {
	hasHierarchy, hasEntity := false, false
	for k := range p.Resource {
		if k == auth.ResourceTenantKey {
			continue
		}
		if isHierarchyResourceKey(k) && isHierarchyScopedPermission(p.Permission) {
			hasHierarchy = true
			continue
		}
		if isEntityResourceKey(k) && isEntityScopedPermission(p.Permission) {
			hasEntity = true
			continue
		}
		// Child creation resolves an existing org/team parent. No creation
		// route has an existing project ID, so project-scoped writes remain
		// rejected rather than accepting a policy that can never match.
		if p.Permission == permOrgWrite && (k == string(auth.ScopeOrganization) || k == string(auth.ScopeTeam)) {
			hasHierarchy = true
			continue
		}
		return apierror.Validation("resource key " + strconv.Quote(k) +
			" is not supplied by any route for permission " + strconv.Quote(p.Permission) +
			"; tenant is supported for every permission; org/team/project for org.read or wildcard; org/team for org.write; entity context keys for entity operations")
	}
	if hasHierarchy && hasEntity {
		return apierror.Validation("hierarchy and entity resource keys cannot be combined; no route supplies both")
	}
	return nil
}

func isEntityResourceKey(k string) bool {
	switch k {
	case "context_id", "site_id", "vrf_id", "site_label", "vrf_label":
		return true
	default:
		return false
	}
}

func isEntityScopedPermission(permission string) bool {
	switch permission {
	case "*", ai.PermEntitiesRead, permAgentWrite, permTagsRead, permTagsWrite,
		permNMSImportRead, permNMSImportWrite,
		ai.PermMetricsRead, permFlowRead, permTestRead,
		ai.PermEventsRead, permAgentRead:
		return true
	default:
		return false
	}
}

// isHierarchyResourceKey reports whether k is one of the org/team/project scope
// keys the hierarchy listing attaches to a resource.
func isHierarchyResourceKey(k string) bool {
	switch auth.PermissionScope(k) {
	case auth.ScopeOrganization, auth.ScopeTeam, auth.ScopeProject:
		return true
	default:
		return false
	}
}

// isHierarchyScopedPermission reports whether a route supplies org/team/project
// resource attributes while evaluating perm. Today only org.read drives the
// hierarchy listing (hierarchyapi.go); "*" applies to every permission and so
// reaches that listing too.
func isHierarchyScopedPermission(perm string) bool {
	return perm == "*" || perm == permOrgRead
}

func (s *Server) handleCreatePolicy(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		auth.Policy
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(r, &body); err != nil {
		return err
	}
	// A missing boolean otherwise becomes false in Policy, so an operator can
	// appear to install a deny while leaving it inert. Require an explicit
	// activation choice; false remains available for staged policies (G7-5).
	if body.Enabled == nil {
		return apierror.Validation("enabled must be explicitly true or false")
	}
	req := body.Policy
	req.Enabled = *body.Enabled
	if req.Effect != auth.PolicyAllow && req.Effect != auth.PolicyDeny {
		return apierror.Validation("effect must be \"allow\" or \"deny\"")
	}
	if err := validatePolicyResourceKeys(req); err != nil {
		return err
	}
	var created *auth.Policy
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		p, e := store.ABACPolicies{}.Create(ctx, sc, req)
		if e != nil {
			return e
		}
		created = p
		return s.recordAudit(ctx, sc, r, "abac.policy_create", p.ID, map[string]any{"effect": string(p.Effect), "permission": p.Permission})
	}); err != nil {
		return err
	}
	s.abac.invalidate(tenantOf(r)) // policy changed — drop the tenant's cached set
	w.Header().Set("Location", "/v1/abac/policies/"+created.ID)
	writeJSON(w, http.StatusCreated, created)
	return nil
}

func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if e := (store.ABACPolicies{}).Delete(ctx, sc, id); e != nil {
			return e
		}
		return s.recordAudit(ctx, sc, r, "abac.policy_delete", id, nil)
	}); err != nil {
		return err
	}
	s.abac.invalidate(tenantOf(r))
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func tenantOf(r *http.Request) string {
	if p := auth.PrincipalFrom(r.Context()); p != nil {
		return p.TenantID
	}
	return ""
}
