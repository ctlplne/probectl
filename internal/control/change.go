// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/change"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/httpbody"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// changeWebhookMaxBody caps an (untrusted) webhook payload at 1 MiB.
const changeWebhookMaxBody = 1 << 20

// webhookAuthFailed is the SINGLE pre-verification rejection shared by BOTH
// webhook ingress handlers (AUTHZ-19). An unknown credential id, a provider
// mismatch, an unknown provider, a bad or missing signature, and a missing
// delivery id all return this one identical 401 — same code, same message — so
// the response can never be used as an oracle to tell a valid credential id apart
// from an invalid one, or a signature miss from an unknown id. Fail closed and
// reveal nothing (docs/guardrails.md G7-12).
func webhookAuthFailed() error {
	return apierror.Unauthorized("webhook authentication failed")
}

// handleChangeWebhook ingests a per-provider-signed change webhook (S29). It is
// mounted OUTSIDE the session-authenticated /v1 surface (like /auth/login) and
// authenticates the delivery itself: the {id} selects a configured credential
// (tenant + provider + secret), the provider verifies the signature/token, and a
// verified body is normalized and persisted under the CREDENTIAL's tenant — never
// the (untrusted) payload's. An unsigned or forged delivery is rejected before any
// normalization or RCA exposure, so a forged change event can never reach the RCA
// and one tenant cannot inject another tenant's changes (docs/guardrails.md G7-12).
func (s *Server) handleChangeWebhook(w http.ResponseWriter, r *http.Request) error {
	provider := r.PathValue("provider")
	id := r.PathValue("id")

	// Bound the body for every ID before looking up credentials. Unknown and
	// known IDs must have the same oversized-body response (AUTHZ-19).
	body, err := httpbody.ReadLimited(r.Body, changeWebhookMaxBody)
	if err != nil {
		if errors.Is(err, httpbody.ErrTooLarge) {
			return apierror.TooLarge("change webhook body exceeds size cap")
		}
		return apierror.BadRequest("cannot read request body")
	}
	cred, ok := s.cfg.ChangeWebhooks[id]
	if !ok || !strings.EqualFold(cred.Provider, provider) {
		// Unknown id, or the URL provider doesn't match the credential: fail closed
		// with the one shared response (no enumeration oracle).
		return webhookAuthFailed()
	}
	p, ok := change.ProviderByName(cred.Provider)
	if !ok {
		return webhookAuthFailed()
	}
	now := time.Now().UTC()
	if !p.Verify(cred.Secret, body, r.Header, now) {
		// unsigned / forged / wrong-token → reject before normalization (fail closed).
		return webhookAuthFailed()
	}
	deliveryID, ok := p.DeliveryID(r.Header)
	if !ok {
		return webhookAuthFailed()
	}
	// A suspended/offboarded tenant's authenticated webhook is refused before
	// normalization or storage. Checking earlier would reveal whether an
	// unsigned credential ID belongs to an inactive tenant (AUTHZ-19).
	if err := s.checkTenantLifecycle(r, cred.TenantID); err != nil {
		return err
	}
	// AUTHZ-19: the replay key is a server-computed fingerprint of the exact
	// authenticated bytes (the body the HMAC signed), so a replay cannot slip
	// through by rotating the client-supplied delivery-id header. It is scoped per
	// credential+provider+tenant in the store.
	bodyFingerprint := hex.EncodeToString(crypto.Hash(body))

	events, err := p.Normalize(body, r.Header, now)
	if err != nil {
		return apierror.BadRequest("cannot parse change payload")
	}

	stored := 0
	duplicate := false
	if len(events) > 0 {
		if s.pool == nil {
			return apierror.Internal("change ingestion requires a database")
		}
		ctx := tenancy.WithTenant(r.Context(), tenancy.ID(cred.TenantID))
		if err := tenancy.InTenant(ctx, s.pool, func(ctx context.Context, sc tenancy.Scope) error {
			fresh, e := (store.WebhookDeliveries{}).Record(ctx, sc, store.WebhookDelivery{
				CredentialID:    id,
				Provider:        cred.Provider,
				DeliveryID:      deliveryID,
				EventCount:      len(events),
				BodyFingerprint: bodyFingerprint,
			})
			if e != nil {
				return e
			}
			if !fresh {
				duplicate = true
				return nil
			}
			for i := range events {
				events[i].TenantID = cred.TenantID // bind to the verified credential
				if _, e := (store.ChangeEvents{}).Create(ctx, sc, events[i]); e != nil {
					return e
				}
				stored++
			}
			_, e = audit.TenantAppend(ctx, sc, "webhook:"+cred.Provider, "change.ingest", id,
				map[string]any{"events": stored, "provider": cred.Provider})
			return e
		}); err != nil {
			return err
		}
	}
	s.log.Info("change webhook ingested", "provider", cred.Provider, "tenant_id", cred.TenantID, "events", stored, "duplicate", duplicate)
	writeJSON(w, http.StatusAccepted, map[string]any{"accepted": stored, "provider": cred.Provider, "duplicate": duplicate})
	return nil
}

// handleListChanges returns the caller tenant's change timeline (newest first).
// changeListLimit bounds the change timeline read. The response states it.
const changeListLimit = 200

// incidentCandidateLimit bounds the ranked candidate-cause list for one
// incident. The response states it.
const incidentCandidateLimit = 500

// changeIngestConfigured reports whether ANY change-ingest webhook credential is
// configured for this tenant.
//
// DPR-152: change events reach probectl only through signed provider webhooks
// (and the device-config projection). With no credential registered, the change
// timeline is empty forever — and an empty timeline reads as "nothing changed",
// which during an investigation is the most misleading answer the product can
// give. The reader is told which of the two it is.
func (s *Server) changeIngestConfigured(tenant string) bool {
	if s.cfg == nil {
		return false
	}
	for _, cred := range s.cfg.ChangeWebhooks {
		if cred.TenantID == tenant {
			return true
		}
	}
	return false
}

// changeWindow is how long before an incident a change is still a suspect.
func (s *Server) changeWindow() time.Duration {
	if s.cfg == nil || s.cfg.ChangeCorrelationWindow <= 0 {
		return 24 * time.Hour
	}
	return s.cfg.ChangeCorrelationWindow
}

// handleIncidentChanges returns the change events correlated to an incident —
// recent changes that share the incident's target/prefix within the correlation
// window, ranked as candidate causes (the "what changed" view, fed to RCA).
func (s *Server) handleIncidentChanges(w http.ResponseWriter, r *http.Request) error {
	scope := s.configEvidenceForRequest(r, permChangeRead)
	id := r.PathValue("id")
	window := s.changeWindow()
	var cands []change.Candidate
	candidatesTruncated := false
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		inc, e := store.Incidents{}.Get(ctx, sc, id)
		if e != nil {
			return e
		}
		// Bound SQL before LIMIT: later changes outside the causality/skew
		// window must not crowd out a relevant pre-incident change.
		evs, e := store.ChangeEvents{}.Between(ctx, sc,
			inc.StartedAt.Add(-window), inc.StartedAt.Add(change.CorrelationSkew), incidentCandidateLimit+1)
		if e != nil {
			return e
		}
		if len(evs) > incidentCandidateLimit {
			evs, candidatesTruncated = evs[:incidentCandidateLimit], true
		}
		projected, e := projectedConfigChanges(ctx, s.deviceOps, sc.Tenant.String())
		if e != nil {
			return e
		}
		evs = mergeChangeEvents(len(evs)+len(projected), evs, projected)
		evs = withoutOwnChanges(evs, inc)
		cands = change.CandidatesForIdentity(evs, inc.Target, inc.Prefix, inc.IdentityContextID, inc.IdentityEntityID, inc.StartedAt, window)
		if len(cands) > incidentCandidateLimit {
			cands, candidatesTruncated = cands[:incidentCandidateLimit], true
		}
		return nil
	}); err != nil {
		return err
	}
	for _, candidate := range cands {
		if err := scope.retain(candidate.Event); err != nil {
			return err
		}
	}
	body, err := json.Marshal(map[string]any{
		"items":               cands,
		"correlation_running": s.correlationActive,
		"effective_limit":     incidentCandidateLimit,
		"truncated":           candidatesTruncated,
	})
	if err != nil {
		return err
	}
	if err := scope.check(r.Context()); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, json.RawMessage(body))
	return nil
}

// changeEventsSource is the ai.EventsSource backed by production event stores:
// the Postgres change timeline plus direct flow summaries when the flow store is
// attached. It opens tenant-scoped (RLS) Postgres reads and passes the engine's
// tenant into the flow store; callers never provide tenant scope.
type changeEventsSource struct {
	pool    *pgxpool.Pool
	flow    flowstore.Store
	configs device.OpsStore
	owner   *Server
}

const aiChangeScanBudget = 10_000

func (s changeEventsSource) QueryEvents(ctx context.Context, tenant string, sel map[string]string, r ai.TimeRange, limit int) ([]ai.Row, error) {
	if limit <= 0 {
		return nil, nil
	}
	var rows []ai.Row
	typ := strings.ToLower(sel["type"])
	if typ == "" || typ == "change" || typ == "bgp" || typ == "routing" {
		start, end := changeEvidenceWindow(r)
		target, prefix, eventID := sel["target"], sel["prefix"], sel["id"]
		selected := func(ev change.Event) bool {
			return (eventID == "" || ev.ID == eventID) &&
				configChangeMatches(ev, sel, target, prefix) && eventTypeMatches(ev, typ)
		}
		var evs []change.Event
		if s.pool != nil {
			if err := tenancy.InTenantReadSnapshot(tenancy.WithTenant(ctx, tenancy.ID(tenant)), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
				var before time.Time
				var beforeID string
				scanned := 0
				for len(evs) < limit && scanned < aiChangeScanBudget {
					page, err := (store.ChangeEvents{}).BetweenPage(ctx, sc, start, end, before, beforeID, 500)
					if err != nil {
						return err
					}
					for _, ev := range page.Events {
						if selected(ev) {
							evs = append(evs, ev)
							if len(evs) == limit {
								break
							}
						}
					}
					scanned += len(page.Events)
					if !page.More || len(evs) == limit {
						return nil
					}
					last := page.Events[len(page.Events)-1]
					before, beforeID = last.OccurredAt, last.ID
				}
				// An incomplete scan must not produce a confident, incomplete RCA.
				return apierror.Unavailable("change evidence exceeds the bounded scan budget")
			}); err != nil {
				return nil, err
			}
		}
		if (typ == "" || typ == "change") && s.configs != nil {
			projected, err := projectedConfigChanges(ctx, s.configs, tenant)
			if err != nil {
				return nil, err
			}
			inWindow := changesBetween(projected, start, end)
			evs = mergeChangeEvents(len(evs)+len(inWindow), evs, inWindow)
		}
		for i := range evs {
			ev := evs[i]
			if !selected(ev) {
				continue
			}
			if (ev.Config != nil && ev.Config.Binding != nil) || ev.Routing != nil {
				scope, ok := ctx.Value(configEvidenceKey{}).(*configEvidenceScope)
				if !ok || scope.server != s.owner || s.owner == nil {
					return nil, apierror.Forbidden("current configuration evidence scope is unavailable")
				}
				if err := scope.retain(ev); err != nil {
					return nil, err
				}
			}
			plane := eventPlane(ev)
			row := ai.Row{
				"id": ev.ID, "kind": eventKind(ev, plane), "plane": plane, "source": ev.Source,
				"change_kind": string(ev.Kind), "title": ev.Title, "summary": ev.Summary,
				"target": ev.Target, "prefix": ev.Prefix, "actor": ev.Actor, "ref": ev.Ref,
				"occurred_at": ev.OccurredAt,
			}
			if ev.Routing != nil {
				row["routing"] = ev.Routing
			}
			if ev.Config != nil {
				row["config_current_id"] = ev.Config.CurrentID
				row["config_current_version"] = ev.Config.CurrentVersion
				row["config_current_hash"] = ev.Config.CurrentHash
				row["config_previous_id"] = ev.Config.PreviousID
				row["config_previous_version"] = ev.Config.PreviousVersion
				row["config_previous_hash"] = ev.Config.PreviousHash
			}
			rows = append(rows, row)
			if len(rows) >= limit {
				break
			}
		}
	}
	if len(rows) < limit && (typ == "" || typ == "flow") && s.flow != nil {
		flowRows, err := s.queryFlowEvents(ctx, tenant, sel, r, limit-len(rows))
		if err != nil {
			return nil, err
		}
		rows = append(rows, flowRows...)
	}
	if scope, ok := ctx.Value(configEvidenceKey{}).(*configEvidenceScope); ok {
		if err := scope.check(ctx); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

func changeEvidenceWindow(r ai.TimeRange) (time.Time, time.Time) {
	end := r.End
	if end.IsZero() {
		end = time.Now().UTC()
	} else {
		end = end.UTC()
	}
	start := r.ChangeStart()
	if start.IsZero() {
		start = end.Add(-24 * time.Hour)
	} else {
		start = start.UTC()
	}
	return start, end
}

func (s changeEventsSource) queryFlowEvents(ctx context.Context, tenant string, sel map[string]string, r ai.TimeRange, limit int) ([]ai.Row, error) {
	if limit <= 0 {
		return nil, nil
	}
	window := r.End.Sub(r.Start)
	if r.Start.IsZero() || r.End.IsZero() || window <= 0 {
		window = time.Hour
	}
	now := r.End
	if now.IsZero() {
		now = time.Now()
	}
	// AI-07: honor the advertised filters. The grouping key is the value the
	// filter matches against, so each of dst/target/asn/src both selects the
	// grouping AND becomes a row filter below (`want`). Previously only `target`
	// filtered and src/dst/asn were silently ignored, so the tool returned
	// unrelated top-talkers regardless of the requested filter.
	by := flowstore.BySrc
	var want string
	var filters []flowstore.Filter
	switch {
	case sel["dst"] != "":
		by, want = flowstore.ByDst, sel["dst"]
	case sel["target"] != "":
		by, want = flowstore.ByDst, sel["target"]
	case sel["prefix"] != "":
		// Who sends to a network: the flows into it, by sender.
		filters = []flowstore.Filter{{Field: flowstore.FilterDst, Value: sel["prefix"]}}
	case sel["asn"] != "":
		by, want = flowstore.BySrcASN, sel["asn"]
	case sel["src"] != "":
		by, want = flowstore.BySrc, sel["src"]
	}
	if want != "" && by != flowstore.BySrcASN {
		// The store looks for the address itself, so one outside the top is found too.
		field := map[string]flowstore.FilterField{flowstore.ByDst: flowstore.FilterDst, flowstore.BySrc: flowstore.FilterSrc}[by]
		filters = []flowstore.Filter{{Field: field, Value: want}}
	}
	tops, err := s.flow.TopTalkers(ctx, flowstore.TopQuery{TenantID: tenant, By: by, Window: window, Limit: limit, Filters: filters, Now: now})
	if err != nil {
		return nil, err
	}
	did := "sent"
	if by == flowstore.ByDst {
		did = "received"
	}
	out := make([]ai.Row, 0, len(tops))
	for i, row := range tops {
		if want != "" && row.Key != want && row.Detail != want {
			continue
		}
		out = append(out, ai.Row{
			"id":      fmt.Sprintf("flow:%s:%d", by, i+1),
			"kind":    "flow.top_talker",
			"plane":   "flow",
			"source":  "flowstore",
			"title":   strings.TrimSpace(row.Key+" "+row.Detail) + " " + did + " " + humanBytes(row.Bytes),
			"summary": trafficWindow(row.Flows, window, sel["prefix"]),
			"target":  row.Key,
			"ref":     "flow:" + by + ":" + row.Key,
			"bytes":   row.Bytes,
			"packets": row.Packets,
			"flows":   row.Flows,
			"detail":  row.Detail,
		})
	}
	return out, nil
}

func trafficWindow(flows uint64, window time.Duration, prefix string) string {
	text := fmt.Sprintf("in %d flows within %s", flows, humanDuration(window))
	if flows == 1 {
		text = "in one flow within " + humanDuration(window)
	}
	if prefix != "" {
		text = "to " + prefix + " " + text
	}
	return text
}

func eventTypeMatches(ev change.Event, typ string) bool {
	switch typ {
	case "", "change":
		return true
	case "bgp", "routing":
		return eventPlane(ev) == "bgp"
	default:
		return false
	}
}

// withoutOwnChanges leaves out the path changes that the incident is made of: what it saw is no cause of it.
func withoutOwnChanges(evs []change.Event, inc *incident.Incident) []change.Event {
	own := map[string]bool{}
	for _, sig := range inc.Signals {
		if id := sig.Attributes[pathChangeIDAttr]; id != "" {
			own[id] = true
		}
	}
	return slices.DeleteFunc(evs, func(ev change.Event) bool { return own[ev.ID] })
}

func eventPlane(ev change.Event) string {
	source := strings.ToLower(ev.Source)
	if source == pathChangeSource {
		return "path" // a trace saw it, and no routing table was read
	}
	kind := strings.ToLower(string(ev.Kind))
	if source == "bgp" || strings.Contains(kind, "bgp") || strings.Contains(kind, "route") || strings.Contains(kind, "routing") {
		return "bgp"
	}
	return "change"
}

func eventKind(ev change.Event, plane string) string {
	if plane == "path" {
		return pathChangeKind
	}
	if plane == "bgp" {
		return "bgp." + strings.TrimPrefix(strings.ToLower(string(ev.Kind)), "bgp.")
	}
	return "change"
}

// changeMatches keeps a change as evidence when it concerns the question's subject
// (or when there is no subject — then recent changes are all relevant context).
func changeMatches(ev change.Event, target, prefix string) bool {
	if target == "" && prefix == "" {
		return true
	}
	return change.Relevant(ev, target, prefix)
}
