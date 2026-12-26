// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// The egress allowlist lets a tenant admin approve internal destinations for
// that tenant's alert deliveries: an exact hostname or a narrow private CIDR,
// over HTTPS only. Everything else stays behind the deny-by-default SSRF
// guard, and loopback, link-local and metadata addresses are refused whatever
// the list says (docs/guardrails.md G7-12). Adding or removing an entry is
// audited in the same transaction.

type egressAllowlistResponse struct {
	Items []store.EgressAllowEntry `json:"items"`
}

type egressAllowRequest struct {
	Entry string `json:"entry"`
	Note  string `json:"note"`
}

func (s *Server) handleListEgressAllowlist(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("the egress allowlist is unavailable")
	}
	var items []store.EgressAllowEntry
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		items, err = (store.EgressAllowlist{}).List(ctx, sc)
		return err
	}); err != nil {
		return err
	}
	if items == nil {
		items = []store.EgressAllowEntry{}
	}
	writeJSON(w, http.StatusOK, egressAllowlistResponse{Items: items})
	return nil
}

func (s *Server) handleAddEgressAllowlist(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("the egress allowlist is unavailable")
	}
	p := auth.PrincipalFrom(r.Context())
	if p == nil || p.TenantID == "" {
		return apierror.Unauthorized("authentication required")
	}
	var req egressAllowRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	var added *store.EgressAllowEntry
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		added, err = (store.EgressAllowlist{}).Add(ctx, sc, req.Entry, strings.TrimSpace(req.Note), p.UserID)
		if err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "egress.allowlist_add", added.ID, map[string]any{"entry": added.Entry})
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, added)
	return nil
}

func (s *Server) handleRemoveEgressAllowlist(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("the egress allowlist is unavailable")
	}
	id := r.PathValue("id")
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		entry, err := (store.EgressAllowlist{}).Remove(ctx, sc, id)
		if err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "egress.allowlist_remove", id, map[string]any{"entry": entry})
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// tenantInternalDestinations reads a tenant's approved list in its own scope.
// No pool means no list: the guard stays at its default.
func tenantInternalDestinations(ctx context.Context, pool *pgxpool.Pool, tenantID string) (crypto.InternalDestinations, error) {
	if pool == nil || tenantID == "" {
		return nil, nil
	}
	var ds crypto.InternalDestinations
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		ds, err = (store.EgressAllowlist{}).Destinations(ctx, sc)
		return err
	})
	return ds, err
}

// internalDestinationsFor is the request principal's tenant list.
func (s *Server) internalDestinationsFor(ctx context.Context) (crypto.InternalDestinations, error) {
	p := auth.PrincipalFrom(ctx)
	if p == nil {
		return nil, nil
	}
	return tenantInternalDestinations(ctx, s.pool, p.TenantID)
}

// AlertInternalClient returns the ChannelDeps hook that gives a delivery to a
// tenant-approved internal destination its own guarded client. A URL the
// tenant did not approve gets nil, so the default guarded client applies.
func AlertInternalClient(pool *pgxpool.Pool, caFile string) func(ctx context.Context, tenantID, rawURL string) (alert.Doer, error) {
	return func(ctx context.Context, tenantID, rawURL string) (alert.Doer, error) {
		u, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil || u.Hostname() == "" {
			return nil, nil
		}
		ds, err := tenantInternalDestinations(ctx, pool, tenantID)
		if err != nil {
			return nil, err
		}
		if !ds.Covers(u.Hostname()) {
			return nil, nil
		}
		client, err := crypto.GuardedHTTPClientForInternal(10*time.Second, caFile, ds, u.Hostname())
		if err != nil {
			return nil, err
		}
		return crypto.RememberReceivers(client), nil
	}
}
