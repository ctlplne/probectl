// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/httpbody"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/notify"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const itsmWebhookMaxBody = 1 << 20

// pgLinkStore implements notify.LinkStore over store.IncidentIntegrations,
// scoping every operation to the tenant through the RLS choke point. A link is
// never visible across tenants.
type pgLinkStore struct{ pool *pgxpool.Pool }

func (p pgLinkStore) Get(ctx context.Context, tenant, incidentID, connector string) (*notify.Link, error) {
	var out *notify.Link
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), p.pool,
		func(c context.Context, sc tenancy.Scope) error {
			l, e := (store.IncidentIntegrations{}).Get(c, sc, incidentID, connector)
			out = l
			return e
		})
	return out, err
}

func (p pgLinkStore) FindByRef(ctx context.Context, tenant, connector, ref string) (*notify.Link, error) {
	var out *notify.Link
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), p.pool,
		func(c context.Context, sc tenancy.Scope) error {
			l, e := (store.IncidentIntegrations{}).FindByRef(c, sc, connector, ref)
			out = l
			return e
		})
	return out, err
}

// Upsert commits a confirmed connector state. A new page or ticket, a
// resolution and a reopen commit together with their audit record, so each
// lifecycle delivery the dispatcher mirrors outward is in the tenant's
// tamper-evident stream (docs/guardrails.md G7-7). A revision-only ticket
// refresh keeps the same state and adds no record.
func (p pgLinkStore) Upsert(ctx context.Context, l notify.Link) error {
	return tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(l.TenantID)), p.pool,
		func(c context.Context, sc tenancy.Scope) error {
			links := store.IncidentIntegrations{}
			before, err := links.Get(c, sc, l.IncidentID, l.Connector)
			if err != nil {
				return err
			}
			if err := links.Upsert(c, sc, l); err != nil {
				return err
			}
			if before != nil && before.Status == l.Status && before.ExternalRef == l.ExternalRef {
				return nil
			}
			return auditNotifyDelivery(c, sc, l)
		})
}

// auditNotifyDelivery records one mirrored connector state in the caller's
// transaction. The external reference is the provider's ticket id or page
// dedup key; credentials and endpoints never enter the record.
func auditNotifyDelivery(ctx context.Context, sc tenancy.Scope, l notify.Link) error {
	return audit.TenantRecord(ctx, sc, "connector:"+l.Connector, "notify.delivery", l.IncidentID, map[string]any{
		"connector": l.Connector, "status": l.Status, "external_ref": l.ExternalRef, "revision": l.Revision,
	})
}

func (p pgLinkStore) ReserveOpen(ctx context.Context, tenant, incidentID, connector string) (bool, error) {
	var acquired bool
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), p.pool,
		func(c context.Context, sc tenancy.Scope) error {
			var err error
			acquired, err = (store.IncidentIntegrations{}).ReserveOpen(c, sc, incidentID, connector)
			return err
		})
	return acquired, err
}

func (p pgLinkStore) CompleteOpen(ctx context.Context, l notify.Link) error {
	return tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(l.TenantID)), p.pool,
		func(c context.Context, sc tenancy.Scope) error {
			if err := (store.IncidentIntegrations{}).CompleteOpen(c, sc, l); err != nil {
				return err
			}
			return auditNotifyDelivery(c, sc, l)
		})
}

func (p pgLinkStore) ReleaseOpen(ctx context.Context, tenant, incidentID, connector string) error {
	return tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), p.pool,
		func(c context.Context, sc tenancy.Scope) error {
			return (store.IncidentIntegrations{}).ReleaseOpen(c, sc, incidentID, connector)
		})
}

func (p pgLinkStore) OpenTicketStatuses(ctx context.Context, tenant, connector, after string, limit int) ([]notify.TicketStatusSnapshot, error) {
	if status, err := NewTenantStatusCache(p.pool, 0).TenantStatus(ctx, tenant); err != nil || status != "active" {
		return nil, err
	}
	var snapshots []notify.TicketStatusSnapshot
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), p.pool,
		func(c context.Context, sc tenancy.Scope) error {
			var err error
			snapshots, err = (store.IncidentIntegrations{}).OpenTicketStatuses(c, sc, connector, after, limit)
			return err
		})
	return snapshots, err
}

func (p pgLinkStore) ResolveTicketStatus(ctx context.Context, snapshot notify.TicketStatusSnapshot) (*incident.Incident, error) {
	if status, err := NewTenantStatusCache(p.pool, 0).TenantStatus(ctx, snapshot.TenantID); err != nil || status != "active" {
		return nil, err
	}
	var resolved *incident.Incident
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(snapshot.TenantID)), p.pool,
		func(c context.Context, sc tenancy.Scope) error {
			links := store.IncidentIntegrations{}
			current, err := links.LockOpenTicketStatus(c, sc, snapshot)
			if err != nil || !current {
				return err
			}
			resolved, err = (store.Incidents{}).Resolve(c, sc, snapshot.IncidentID)
			if err != nil {
				return err
			}
			// Commit the origin link with the incident so restart reconciliation
			// cannot echo the resolution back to the provider that originated it.
			if err := links.Upsert(c, sc, notify.Link{
				TenantID: sc.Tenant.String(), IncidentID: snapshot.IncidentID, Connector: snapshot.Connector,
				ExternalRef: snapshot.ExternalRef, Status: "resolved", Revision: resolved.SignalCount,
			}); err != nil {
				return err
			}
			_, err = audit.TenantAppend(c, sc, "connector:"+snapshot.Connector, "incident.resolve", snapshot.IncidentID,
				map[string]any{"source": snapshot.Connector, "external_ref": snapshot.ExternalRef})
			return err
		})
	if err != nil {
		return nil, err
	}
	return resolved, nil
}

func (p pgLinkStore) ListIncidents(ctx context.Context, tenant string) ([]incident.Incident, error) {
	var out []incident.Incident
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), p.pool,
		func(c context.Context, sc tenancy.Scope) error {
			var e error
			out, e = (store.Incidents{}).ForTicketSync(c, sc, store.DefaultIncidentListLimit)
			return e
		})
	return out, err
}

// BuildDispatcher constructs the on-call/ITSM dispatcher from config. It returns
// (nil, false) unless connectors are configured — OFF by default, since each
// connector is an outbound connection to the operator's tooling. Per-tenant
// routing: a connector only ever fires for its own tenant.
func BuildDispatcher(cfg *config.Config, pool *pgxpool.Pool, log *slog.Logger) (*notify.Dispatcher, bool) {
	if log == nil {
		log = slog.Default()
	}
	if cfg == nil || pool == nil || len(cfg.NotifyConnectors) == 0 {
		return nil, false
	}
	client, err := NotifyHTTPClient(cfg)
	if err != nil {
		// Fail closed: without the configured trust anchor no connector may fall
		// back to different roots (docs/guardrails.md G7-12).
		log.Error("notify: PROBECTL_NOTIFY_CA_FILE is unusable; on-call/ITSM delivery stays off", "error", err)
		return nil, false
	}
	d := notify.NewDispatcher(pgLinkStore{pool: pool}, log)
	n := 0
	for _, nc := range cfg.NotifyConnectors {
		c, err := notify.NewTenantConnector(nc.TenantID, nc.Provider, nc.Endpoint, nc.Secret, client)
		if err != nil {
			log.Warn("notify: connector configuration is invalid; skipping", "provider", nc.Provider, "error", err)
			continue
		}
		d.Register(nc.TenantID, c)
		n++
	}
	if n == 0 {
		return nil, false
	}
	return d, true
}

// notifyConnectorTimeout matches the hardened default a connector uses when no
// client is injected.
const notifyConnectorTimeout = 15 * time.Second

// NotifyHTTPClient returns the connector HTTP client anchored on
// PROBECTL_NOTIFY_CA_FILE, or nil (the hardened system-roots default) when no
// bundle is configured. Certificate validation is never disabled.
func NotifyHTTPClient(cfg *config.Config) (notify.Doer, error) {
	if cfg == nil || strings.TrimSpace(cfg.NotifyCAFile) == "" {
		return nil, nil
	}
	client, err := crypto.HardenedHTTPClientWithCAFile(notifyConnectorTimeout, cfg.NotifyCAFile)
	if err != nil {
		return nil, err
	}
	return crypto.RememberReceivers(client), nil
}

// NotifyObserver returns an incident observer that pages on-call + opens tickets
// when an incident OPENS (S33). A correlated update to an existing incident is not
// re-notified (avoid alert spam). A nil dispatcher is a no-op.
func NotifyObserver(d *notify.Dispatcher, _ *slog.Logger) incident.Observer {
	return func(ctx context.Context, inc *incident.Incident, opened bool) {
		if d == nil || inc == nil {
			return
		}
		if opened {
			d.Opened(ctx, *inc)
		} else {
			d.Updated(ctx, *inc)
		}
	}
}

// handleITSMWebhook ingests an inbound status-sync webhook from an ITSM/on-call
// system (S33). It authenticates the delivery (HMAC/token over TLS), maps the
// external ref back to the incident (tenant-scoped), resolves the incident on a
// "resolved", then syncs the OTHER connectors — never echoing back to the origin
// (loop protection). It is mounted off /v1 (an ingest surface) and authenticates
// itself, like the change-webhook receiver.
func (s *Server) handleITSMWebhook(w http.ResponseWriter, r *http.Request) error {
	provider := r.PathValue("provider")
	id := r.PathValue("id")

	// Bound the body for every ID before looking up credentials so oversized
	// requests cannot distinguish a known from an unknown ID (AUTHZ-19).
	body, err := httpbody.ReadLimited(r.Body, itsmWebhookMaxBody)
	if err != nil {
		if errors.Is(err, httpbody.ErrTooLarge) {
			return apierror.TooLarge("ITSM webhook body exceeds size cap")
		}
		return apierror.BadRequest("cannot read request body")
	}
	cred, ok := s.cfg.NotifyInbound[id]
	if !ok || !strings.EqualFold(cred.Provider, provider) {
		// Unknown id, or the URL provider doesn't match: fail closed with the one
		// shared response (no enumeration oracle) — identical to the change webhook.
		return webhookAuthFailed()
	}
	if !notify.VerifyInbound(cred.Secret, body, r.Header) {
		// unsigned / forged / wrong-token → reject before any state change.
		return webhookAuthFailed()
	}
	// Authenticate before consulting tenant lifecycle; otherwise an unsigned
	// request reveals that a credential belongs to a suspended tenant. The
	// tenant is still checked before parsing or changing state (AUTHZ-19).
	if err := s.checkTenantLifecycle(r, cred.TenantID); err != nil {
		return err
	}
	res, ok := notify.ParseInbound(provider, body)
	if !ok {
		return apierror.BadRequest("cannot parse webhook payload")
	}
	if s.pool == nil {
		return apierror.Internal("itsm sync requires a database")
	}

	var resolved *incident.Incident
	ctx := tenancy.WithTenant(r.Context(), tenancy.ID(cred.TenantID))
	if err := tenancy.InTenant(ctx, s.pool, func(c context.Context, sc tenancy.Scope) error {
		link, e := (store.IncidentIntegrations{}).FindByRef(c, sc, provider, res.ExternalRef)
		if e != nil || link == nil {
			return e // unknown external ref → no-op
		}
		if !res.Resolved {
			return nil
		}
		inc, e := (store.Incidents{}).Get(c, sc, link.IncidentID)
		if e != nil {
			return e
		}
		if inc.Status != incident.StatusOpen {
			return nil // already resolved — idempotent
		}
		x, e := (store.Incidents{}).Resolve(c, sc, link.IncidentID)
		if e != nil {
			return e
		}
		resolved = x
		_, e = audit.TenantAppend(c, sc, "webhook:"+provider, "incident.resolve", link.IncidentID,
			map[string]any{"source": provider, "external_ref": res.ExternalRef})
		return e
	}); err != nil {
		return err
	}

	// Sync the resolution to the OTHER connectors (the dispatcher skips the origin
	// — loop protection — and marks the origin's link resolved).
	if resolved != nil && s.dispatcher != nil {
		s.dispatcher.Resolved(r.Context(), *resolved, provider)
	}
	s.log.Info("itsm webhook ingested", "provider", provider, "tenant_id", cred.TenantID, "resolved", resolved != nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"provider": provider, "resolved": resolved != nil})
	return nil
}
