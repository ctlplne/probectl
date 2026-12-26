// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"net/http"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
)

type auditFacet string

const (
	auditFacetMutation      auditFacet = "mutation"
	auditFacetSensitiveRead auditFacet = "sensitive_read"
	auditFacetExport        auditFacet = "export"
	auditFacetOperational   auditFacet = "operational_action"
)

type auditMode string

const (
	auditModeExplicit auditMode = "explicit"
	auditModeWrapped  auditMode = "wrapped"
)

type auditRoutePolicy struct {
	Facet  auditFacet
	Mode   auditMode
	Action string
	Target string
}

func auditExplicit(facet auditFacet, action string) auditRoutePolicy {
	return auditRoutePolicy{Facet: facet, Mode: auditModeExplicit, Action: action}
}

func auditWrapped(facet auditFacet) auditRoutePolicy {
	return auditRoutePolicy{Facet: facet, Mode: auditModeWrapped}
}

func routeKey(method, pattern string) string { return method + " " + pattern }

func auditPolicyFor(method, pattern string) (auditRoutePolicy, bool) {
	p, ok := auditPolicyMatrix[routeKey(method, pattern)]
	if !ok {
		return auditRoutePolicy{}, false
	}
	return p.withDefaults(pattern), true
}

func (p auditRoutePolicy) withDefaults(pattern string) auditRoutePolicy {
	if p.Target == "" {
		p.Target = pattern
	}
	if p.Action == "" {
		p.Action = defaultAuditAction(p.Facet, pattern)
	}
	return p
}

func defaultAuditAction(facet auditFacet, pattern string) string {
	prefix := "access"
	switch facet {
	case auditFacetMutation:
		prefix = "access.mutate"
	case auditFacetSensitiveRead:
		prefix = "access.read"
	case auditFacetExport:
		prefix = "access.export"
	case auditFacetOperational:
		prefix = "access.operate"
	}
	base := strings.Trim(strings.TrimPrefix(pattern, "/v1/"), "/")
	base = strings.ReplaceAll(base, "{id}", "id")
	base = strings.NewReplacer("/", ".", "-", "_").Replace(base)
	if base == "" {
		base = "route"
	}
	return prefix + "." + base
}

func (p auditRoutePolicy) active() bool {
	return p.Mode == auditModeExplicit || p.Mode == auditModeWrapped
}

// auditRequiredFacet is the guardrail classifier used by the test suite: every
// tenant data-access route is either in this matrix or explicitly exempted.
func auditRequiredFacet(method, pattern string) (auditFacet, bool) {
	key := routeKey(method, pattern)
	if auditExemptRoutes[key] {
		return "", false
	}
	if auditExportRoutes[key] {
		return auditFacetExport, true
	}
	if auditSensitiveReadRoutes[key] {
		return auditFacetSensitiveRead, true
	}
	if auditOperationalRoutes[key] || strings.HasPrefix(pattern, "/v1/remediation") ||
		strings.HasPrefix(pattern, "/v1/rollouts") || strings.HasPrefix(pattern, "/v1/a2a/") {
		return auditFacetOperational, true
	}
	if method == http.MethodGet {
		return auditFacetSensitiveRead, true
	}
	return auditFacetMutation, true
}

// auditRoute records route-level audit events for policies whose handlers do
// not already append an explicit domain audit event. Pool-less unit servers
// cannot write the audit table, so they skip the wrapper while retaining the
// policy metadata that the coverage test verifies.
func (s *Server) auditRoute(rt apiRoute, p auditRoutePolicy, next apiHandler) apiHandler {
	p = p.withDefaults(rt.Pattern)
	return func(w http.ResponseWriter, r *http.Request) error {
		if s.pool != nil || s.routeAudit != nil {
			data := map[string]any{
				"facet":  string(p.Facet),
				"method": rt.Method,
				"path":   rt.Pattern,
			}
			// AUD-10: every access.* event carries the "from where" (ip, hashed
			// user agent, request id). outcome is "authorized": this event is
			// written BEFORE the handler and fail-closes a mutation/export/
			// operation whose audit cannot be recorded, so its presence means the
			// request cleared authN+authZ and the action was performed; genuine
			// pass/fail of the credential decision is recorded by the explicit
			// auth.login / auth.login_failed events.
			data = s.withRequestContext(r, data, "authorized")
			if who := auth.PrincipalFrom(r.Context()); who != nil && who.Screen != "" {
				data["screen"] = true
			}
			key, run, repeats := s.readRunOf(r, p, data, time.Now())
			since, counted := 0, false
			if repeats {
				// While events wait for a database that takes writes, each read waits there by itself (auditdefer.go).
				if s.deferredAudit.pending() == 0 {
					since, counted = s.repeatedReads.count(key, run.began)
				}
				if counted {
					return next(w, r)
				}
				if since > 0 {
					data["reads_since_last_record"] = since
				}
				data["repeats_counted_until"] = run.began.Add(run.window).UTC().Format(time.RFC3339)
			}
			if err := s.appendRouteAudit(r, p.Action, p.Target, data); err != nil {
				if !writesRefused(err) {
					s.repeatedReads.notRecorded(key, since)
					return err
				}
				// DPR-101: the database is read-only (failover). A sensitive
				// read can proceed after its audit event has been queued for
				// replay. Other actions require a writable audit store.
				repeats = false // a count would go with the process, and what waits in the queue would not
				delete(data, "repeats_counted_until")
				if p.Facet != auditFacetSensitiveRead || !s.deferRouteAudit(r, p.Action, p.Target, data) {
					s.repeatedReads.notRecorded(key, since)
					return auditWritesRefused(w)
				}
			}
			if repeats {
				s.repeatedReads.recorded(key, run)
			}
		}
		return next(w, r)
	}
}

var auditExemptRoutes = map[string]bool{
	"GET /v1/audit":        true, // audit-console polling must not grow the chain it reads.
	"GET /v1/audit/verify": true,
	"GET /v1/me":           true,
}

var auditExportRoutes = map[string]bool{
	"GET /v1/explorer/flow-snapshots/{id}/csv": true,
	"GET /v1/tests/bundle":                     true,
	"GET /v1/prometheus/federate":              true,
	"GET /v1/compliance/evidence":              true,
	"GET /v1/compliance/auditor-bundle":        true,
	"GET /v1/slos/openslo":                     true,
	"GET /v1/lifecycle/export":                 true,
	"POST /v1/lifecycle/subjects/export":       true,
	"GET /v1/diagnostics/bundle":               true,
	"POST /v1/incidents/{id}/shares":           true,
	"POST /v1/incidents/{id}/exports":          true,
	"POST /v1/incidents/{id}/drafts":           true,
	"GET /v1/topology/whatif/export":           true,
	"POST /v1/dashboard-reports":               true,
	"GET /v1/dashboard-report-artifacts/{id}":  true,
	"GET /v1/dashboards/{id}/manifest":         true,
}

var auditSensitiveReadRoutes = map[string]bool{
	"GET /v1/remediation/proposals/{id}/diversion-review":              true,
	"GET /v1/remediation/proposals/{id}/flowspec-handoff":              true,
	"POST /v1/incidents/{id}/verdict":                                  true,
	"POST /v1/incidents/{id}/impact":                                   true,
	"GET /v1/incidents/{id}/ddos-report":                               true,
	"POST /v1/tags/tests/resolve":                                      true,
	"POST /v1/entity-contexts/{context_id}/tag-imports/netbox/preview": true,
	"POST /v1/audit/ir/{event_ref}/reveal":                             true,
	"POST /v1/nms-imports/poll-target-preview":                         true,
	"POST /v1/nms-imports/alert-target-preview":                        true,
	"POST /v1/grafana/api/v1/query":                                    true,
	"POST /v1/grafana/api/v1/query_range":                              true,
	"POST /v1/grafana/api/v1/series":                                   true,
	"POST /v1/grafana/api/v1/labels":                                   true,
	"POST /v1/alerts/maintenance/preview":                              true,
	"POST /v1/ai/ask":                                                  true,
	"POST /v1/explorer/query":                                          true,
	"POST /v1/flows/capacity/agreements/{id}/check":                    true,
	"POST /v1/flows/capacity/agreements/{id}/sla":                      true,
	"POST /v1/flows/capacity/sla-claims":                               true,
	"POST /v1/flows/capacity/forecast":                                 true,
	"POST /v1/flows/peering-estimate":                                  true,
	"POST /v1/cost/bill-check":                                         true,
	"POST /v1/flows/routing-transfer-estimate":                         true,
	"POST /v1/remediation/routing-transfer-dry-run":                    true,
	"GET /v1/remediation/routing-transfer-reviews/{id}":                true,
	"GET /v1/remediation/routing-transfer-reviews/{id}/rollback":       true,
	"POST /v1/explorer/flow-views/{id}/query":                          true,
	"POST /v1/explorer/flow-views/{id}/field-comparison":               true,
	"POST /v1/explorer/flow-views/{id}/ddos-assessment":                true,
	"POST /v1/explorer/flow-views/{id}/subscriber-usage":               true,
	"POST /v1/explorer/compare":                                        true,
	"POST /v1/ai/author":                                               true,
}

var auditOperationalRoutes = map[string]bool{
	"POST /v1/tests/{id}/path":       true,
	"POST /v1/agents/enroll-tokens":  true,
	"POST /v1/collectors/register":   true,
	"POST /v1/agents/{id}/revoke":    true,
	"POST /v1/alerts/active/silence": true,
	"POST /v1/alerts/active/ack":     true,
	"POST /v1/security/keys/rotate":  true,
	"POST /v1/topology/whatif":       true,
	"POST /v1/ai/discover":           true,
}

const auditAlertWorkflowRoute = "GET /v1/alerts/active/{fingerprint}/workflow"

var auditPolicyMatrix = map[string]auditRoutePolicy{
	"GET /v1/entity-contexts/{context_id}/interfaces/{id}/role":             auditWrapped(auditFacetSensitiveRead),
	"GET /v1/entity-contexts/{context_id}/interface-role-policy":            auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/entity-contexts/{context_id}/interface-role-policy":            auditExplicit(auditFacetMutation, "interface.role.policy.updated"),
	"GET /v1/entity-contexts/{context_id}/interfaces/{id}/role-override":    auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/entity-contexts/{context_id}/interfaces/{id}/role-override":    auditExplicit(auditFacetMutation, "interface.role.override.updated"),
	"DELETE /v1/entity-contexts/{context_id}/interfaces/{id}/role-override": auditExplicit(auditFacetMutation, "interface.role.override.reset"),
	"POST /v1/audit/ir/{event_ref}/reveal": auditExplicit(
		auditFacetSensitiveRead,
		"provider.ir_attribution_reveal",
	),
	"GET /v1/tests":                                                       auditWrapped(auditFacetSensitiveRead),
	"POST /v1/tests":                                                      auditExplicit(auditFacetMutation, "test.create"),
	"POST /v1/tests/{id}/runs":                                            auditExplicit(auditFacetMutation, "test.instant.create"),
	"GET /v1/test-runs/{id}":                                              auditWrapped(auditFacetSensitiveRead),
	"GET /v1/test-runs/{id}/events":                                       auditWrapped(auditFacetSensitiveRead),
	"GET /v1/tests/{id}":                                                  auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/tests/{id}":                                                  auditExplicit(auditFacetMutation, "test.update"),
	"DELETE /v1/tests/{id}":                                               auditExplicit(auditFacetMutation, "test.delete"),
	"GET /v1/tests/bundle":                                                auditWrapped(auditFacetExport),
	"GET /v1/tests/{id}/path":                                             auditWrapped(auditFacetSensitiveRead),
	"GET /v1/tests/{id}/path/history":                                     auditWrapped(auditFacetSensitiveRead),
	"GET /v1/tests/{id}/path/vantages":                                    auditWrapped(auditFacetSensitiveRead),
	"GET /v1/tests/{id}/path/overlay":                                     auditWrapped(auditFacetSensitiveRead),
	"GET /v1/tests/{id}/path/entities":                                    auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/tests/{id}/entity-context":                                   auditExplicit(auditFacetMutation, "entity.path_context.assigned"),
	"PUT /v1/tests/{id}/tags":                                             auditExplicit(auditFacetMutation, "test.tags.updated"),
	"GET /v1/entity-contexts":                                             auditWrapped(auditFacetSensitiveRead),
	"GET /v1/tags":                                                        auditWrapped(auditFacetSensitiveRead),
	"POST /v1/tags/tests/resolve":                                         auditWrapped(auditFacetSensitiveRead),
	"POST /v1/tags":                                                       auditExplicit(auditFacetMutation, "tag.definition.created"),
	"PUT /v1/tags/{id}":                                                   auditExplicit(auditFacetMutation, "tag.definition.renamed"),
	"DELETE /v1/tags/{id}":                                                auditExplicit(auditFacetMutation, "tag.definition.deleted"),
	"GET /v1/entity-contexts/{context_id}/tag-rules":                      auditWrapped(auditFacetSensitiveRead),
	"POST /v1/entity-contexts/{context_id}/tag-rules":                     auditExplicit(auditFacetMutation, "tag.rule.created"),
	"PUT /v1/entity-contexts/{context_id}/tag-rules/{id}":                 auditExplicit(auditFacetMutation, "tag.rule.updated"),
	"DELETE /v1/entity-contexts/{context_id}/tag-rules/{id}":              auditExplicit(auditFacetMutation, "tag.rule.deleted"),
	"GET /v1/entity-contexts/{context_id}/tag-assignments":                auditWrapped(auditFacetSensitiveRead),
	"GET /v1/entity-contexts/{context_id}/resolved-tags":                  auditWrapped(auditFacetSensitiveRead),
	"POST /v1/entity-contexts/{context_id}/tag-assignments":               auditExplicit(auditFacetMutation, "tag.assignment.created"),
	"PUT /v1/entity-contexts/{context_id}/tag-assignments/{id}":           auditExplicit(auditFacetMutation, "tag.assignment.updated"),
	"DELETE /v1/entity-contexts/{context_id}/tag-assignments/{id}":        auditExplicit(auditFacetMutation, "tag.assignment.deleted"),
	"POST /v1/entity-contexts/{context_id}/tag-imports/netbox/preview":    auditWrapped(auditFacetSensitiveRead),
	"POST /v1/entity-contexts/{context_id}/tag-imports/netbox/apply":      auditExplicit(auditFacetMutation, "tag.assignment.imported"),
	"POST /v1/nms-imports/sources":                                        auditExplicit(auditFacetMutation, "nms_import.source_configured"),
	"POST /v1/nms-imports/sources/{instance}/disable":                     auditExplicit(auditFacetMutation, "nms_import.source_disabled"),
	"POST /v1/nms-imports/live-plans":                                     auditExplicit(auditFacetMutation, "nms_import.capture_started"),
	"POST /v1/nms-imports/export-plans":                                   auditExplicit(auditFacetMutation, "nms_import.capture_started"),
	"GET /v1/nms-imports/poll-proposals":                                  auditWrapped(auditFacetSensitiveRead),
	"POST /v1/nms-imports/poll-target-preview":                            auditWrapped(auditFacetSensitiveRead),
	"POST /v1/nms-imports/alert-target-preview":                           auditWrapped(auditFacetSensitiveRead),
	"POST /v1/nms-imports/alert-target-apply":                             auditExplicit(auditFacetMutation, "nms_import.alert_applied"),
	"POST /v1/nms-imports/{id}/advance":                                   auditExplicit(auditFacetMutation, "nms_import.capture_step_completed"),
	"POST /v1/nms-imports/{id}/export-pages":                              auditExplicit(auditFacetMutation, "nms_import.page_captured"),
	"POST /v1/nms-imports/{id}/export-seal":                               auditExplicit(auditFacetMutation, "nms_import.capture_sealed"),
	"POST /v1/nms-imports/{id}/verify-before-apply":                       auditExplicit(auditFacetMutation, "nms_import.apply_source_verified"),
	"POST /v1/nms-imports/{id}/apply":                                     auditExplicit(auditFacetMutation, "nms_import.chunk_applied"),
	"GET /v1/nms-imports/{id}/rows":                                       auditWrapped(auditFacetSensitiveRead),
	"GET /v1/nms-imports/{id}/dry-run":                                    auditWrapped(auditFacetSensitiveRead),
	"POST /v1/nms-imports/{id}/review-choices":                            auditExplicit(auditFacetMutation, "nms_import.review_choices_set"),
	"POST /v1/nms-imports/{id}/finalize-review":                           auditExplicit(auditFacetMutation, "nms_import.review_finalized"),
	"POST /v1/entity-contexts":                                            auditExplicit(auditFacetMutation, "entity.context.created"),
	http.MethodPost + " " + kubernetesSourcePath:                          auditExplicit(auditFacetMutation, "kubernetes.inventory_source.assigned"),
	http.MethodDelete + " " + kubernetesSourceIDPath:                      auditExplicit(auditFacetMutation, "kubernetes.inventory_source.revoked"),
	"PUT /v1/entity-source-contexts":                                      auditExplicit(auditFacetMutation, "entity.source.assigned"),
	"GET /v1/entity-contexts/{context_id}/bgp-routing-bindings":           auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/entity-contexts/{context_id}/bgp-routing-bindings":           auditExplicit(auditFacetMutation, "bgp.routing_bindings.replaced"),
	"GET /v1/entities":                                                    auditWrapped(auditFacetSensitiveRead),
	"POST /v1/entities":                                                   auditExplicit(auditFacetMutation, "entity.created"),
	"PUT /v1/entities/{id}/network-prefix":                                auditExplicit(auditFacetMutation, "entity.network_prefix.updated"),
	"GET /v1/entities/resolve":                                            auditWrapped(auditFacetSensitiveRead),
	"GET /v1/entities/{id}":                                               auditWrapped(auditFacetSensitiveRead),
	"GET /v1/entities/{id}/evidence":                                      auditWrapped(auditFacetSensitiveRead),
	"GET /v1/entities/{id}/resolver-dns-coverage":                         auditWrapped(auditFacetSensitiveRead),
	"GET /v1/entities/{id}/links":                                         auditWrapped(auditFacetSensitiveRead),
	"POST /v1/tests/{id}/path":                                            auditWrapped(auditFacetOperational),
	"GET /v1/agents":                                                      auditWrapped(auditFacetSensitiveRead),
	"GET /v1/onboarding/progress":                                         auditWrapped(auditFacetSensitiveRead),
	"POST /v1/agents/enroll-tokens":                                       auditExplicit(auditFacetOperational, "agent.enroll_token_minted"),
	"POST /v1/collectors/register":                                        auditExplicit(auditFacetOperational, "collector.registered"),
	"POST /v1/agents/{id}/revoke":                                         auditExplicit(auditFacetOperational, "agent.revoked"),
	"GET /v1/agents/{id}":                                                 auditWrapped(auditFacetSensitiveRead),
	"PATCH /v1/agents/{id}":                                               auditExplicit(auditFacetMutation, "agent.update"),
	"DELETE /v1/agents/{id}":                                              auditExplicit(auditFacetMutation, "agent.delete"),
	"GET /v1/dashboards":                                                  auditWrapped(auditFacetSensitiveRead),
	"GET /v1/device-discovery/collectors":                                 auditWrapped(auditFacetSensitiveRead),
	"GET /v1/device-discovery/jobs":                                       auditWrapped(auditFacetSensitiveRead),
	"POST /v1/device-discovery/jobs":                                      auditExplicit(auditFacetMutation, "device.discovery_create"),
	"GET /v1/device-discovery/jobs/{id}":                                  auditWrapped(auditFacetSensitiveRead),
	"POST /v1/device-discovery/jobs/{id}/run":                             auditExplicit(auditFacetMutation, "device.discovery_run"),
	"POST /v1/device-discovery/jobs/{id}/review":                          auditExplicit(auditFacetMutation, "device.discovery_review"),
	"GET /v1/device-discovery/devices":                                    auditWrapped(auditFacetSensitiveRead),
	"POST /v1/device-discovery/jobs/{id}/stream":                          auditExplicit(auditFacetMutation, "device.stream"),
	"POST /v1/device-discovery/devices/stream":                            auditExplicit(auditFacetMutation, "device.stream"),
	"DELETE /v1/device-discovery/jobs/{id}":                               auditExplicit(auditFacetMutation, "device.discovery_delete"),
	"POST /v1/device-discovery/work":                                      auditExplicit(auditFacetMutation, "device.discovery_claim"),
	"POST /v1/device-discovery/jobs/{id}/results":                         auditExplicit(auditFacetMutation, "device.discovery_result"),
	"POST /v1/dashboards":                                                 auditExplicit(auditFacetMutation, "dashboard.save"),
	"GET /v1/dashboards/{id}":                                             auditWrapped(auditFacetSensitiveRead),
	"DELETE /v1/dashboards/{id}":                                          auditExplicit(auditFacetMutation, "dashboard.delete"),
	"DELETE /v1/dashboard-report-schedules/{id}":                          auditExplicit(auditFacetMutation, "dashboard.report_schedule_delete"),
	"DELETE /v1/dashboard-report-artifacts/{id}":                          auditExplicit(auditFacetMutation, "dashboard.report_artifact_delete"),
	"GET /v1/custom-dashboards":                                           auditWrapped(auditFacetSensitiveRead),
	"POST /v1/custom-dashboards":                                          auditExplicit(auditFacetMutation, "dashboard.custom_create"),
	"GET /v1/custom-dashboards/{id}":                                      auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/custom-dashboards/{id}":                                      auditExplicit(auditFacetMutation, "dashboard.custom_update"),
	"DELETE /v1/custom-dashboards/{id}":                                   auditExplicit(auditFacetMutation, "dashboard.custom_delete"),
	"POST /v1/custom-dashboards/{id}/screens":                             auditExplicit(auditFacetMutation, "screen.code"),
	"GET /v1/dashboards/{id}/manifest":                                    auditExplicit(auditFacetExport, "dashboard.manifest_export"),
	"POST /v1/dashboard-manifests/import":                                 auditExplicit(auditFacetMutation, "dashboard.manifest_import"),
	"GET /v1/dashboard-report-schedules":                                  auditWrapped(auditFacetSensitiveRead),
	"POST /v1/dashboard-report-schedules":                                 auditExplicit(auditFacetMutation, "dashboard.report_schedule"),
	"PATCH /v1/dashboard-report-schedules/{id}":                           auditExplicit(auditFacetMutation, "dashboard.report_schedule_update"),
	"POST /v1/dashboard-reports":                                          auditExplicit(auditFacetExport, "dashboard.report_export"),
	"GET /v1/dashboard-report-artifacts":                                  auditWrapped(auditFacetSensitiveRead),
	"GET /v1/dashboard-report-artifacts/{id}":                             auditExplicit(auditFacetExport, "dashboard.report_download"),
	"GET /v1/alerts":                                                      auditWrapped(auditFacetSensitiveRead),
	"POST /v1/alerts":                                                     auditExplicit(auditFacetMutation, "alert.create"),
	"GET /v1/alerts/active":                                               auditWrapped(auditFacetSensitiveRead),
	auditAlertWorkflowRoute:                                               auditWrapped(auditFacetSensitiveRead),
	"POST /v1/alerts/active/silence":                                      auditExplicit(auditFacetOperational, "alert.silence"),
	"POST /v1/alerts/active/ack":                                          auditExplicit(auditFacetOperational, "alert.acknowledge|incident.take"),
	"POST /v1/alerts/test-channel":                                        auditExplicit(auditFacetMutation, "alert.channel_test"),
	"GET /v1/alerts/maintenance":                                          auditWrapped(auditFacetSensitiveRead),
	"POST /v1/alerts/maintenance":                                         auditExplicit(auditFacetMutation, "alert.maintenance_upsert"),
	"POST /v1/alerts/maintenance/preview":                                 auditWrapped(auditFacetSensitiveRead),
	"DELETE /v1/alerts/maintenance/{id}":                                  auditExplicit(auditFacetMutation, "alert.maintenance_delete"),
	"GET /v1/alerts/{id}/evaluations":                                     auditWrapped(auditFacetSensitiveRead),
	"GET /v1/alerts/rules/{id}/query-group":                               auditWrapped(auditFacetSensitiveRead),
	"GET /v1/alerts/rules/{id}/field-receipt":                             auditWrapped(auditFacetSensitiveRead),
	"GET /v1/alerts/rules/{id}/ddos-receipt":                              auditWrapped(auditFacetSensitiveRead),
	"GET /v1/alerts/rules/{id}/query-source":                              auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/alerts/rules/{id}/query-source":                              auditExplicit(auditFacetMutation, "alert.query_source.set"),
	"DELETE /v1/alerts/rules/{id}/query-source":                           auditExplicit(auditFacetMutation, "alert.query_source.clear"),
	"GET /v1/alerts/rules/{id}/path-health-source":                        auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/alerts/rules/{id}/path-health-source":                        auditExplicit(auditFacetMutation, "alert.path_health_source.set"),
	"DELETE /v1/alerts/rules/{id}/path-health-source":                     auditExplicit(auditFacetMutation, "alert.path_health_source.clear"),
	"GET /v1/alerts/rules/{id}/seasonal-source":                           auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/alerts/rules/{id}/seasonal-source":                           auditExplicit(auditFacetMutation, "alert.seasonal_source.set"),
	"DELETE /v1/alerts/rules/{id}/seasonal-source":                        auditExplicit(auditFacetMutation, "alert.seasonal_source.clear"),
	"GET /v1/alerts/rules/{id}/dependency-policy":                         auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/alerts/rules/{id}/dependency-policy":                         auditExplicit(auditFacetMutation, "alert.dependency_policy.set"),
	"DELETE /v1/alerts/rules/{id}/dependency-policy":                      auditExplicit(auditFacetMutation, "alert.dependency_policy.clear"),
	"GET /v1/alerts/rules/{id}/tag-filter":                                auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/alerts/rules/{id}/tag-filter":                                auditExplicit(auditFacetMutation, "alert.tag_filter.set"),
	"DELETE /v1/alerts/rules/{id}/tag-filter":                             auditExplicit(auditFacetMutation, "alert.tag_filter.clear"),
	"GET /v1/alerts/{id}":                                                 auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/alerts/{id}":                                                 auditExplicit(auditFacetMutation, "alert.update"),
	"DELETE /v1/alerts/{id}":                                              auditExplicit(auditFacetMutation, "alert.delete"),
	"GET /v1/incidents":                                                   auditWrapped(auditFacetSensitiveRead),
	"GET /v1/incidents/{id}":                                              auditWrapped(auditFacetSensitiveRead),
	"POST /v1/incidents/{id}/impact":                                      auditWrapped(auditFacetSensitiveRead),
	"GET /v1/incidents/{id}/ddos-report":                                  auditWrapped(auditFacetSensitiveRead),
	"POST /v1/incidents/{id}/verdict":                                     auditWrapped(auditFacetSensitiveRead),
	"GET /v1/incidents/{id}/changes":                                      auditWrapped(auditFacetSensitiveRead),
	"GET /v1/incidents/{id}/journal":                                      auditWrapped(auditFacetSensitiveRead),
	"POST /v1/incidents/{id}/journal":                                     auditExplicit(auditFacetMutation, "incident.journal_append"),
	"POST /v1/incidents/{id}/shares":                                      auditExplicit(auditFacetExport, "incident.share_create"),
	"POST /v1/incidents/{id}/exports":                                     auditExplicit(auditFacetExport, "incident.evidence_export"),
	"POST /v1/incidents/{id}/drafts":                                      auditExplicit(auditFacetExport, incidentDraftAuditAction),
	"POST /v1/incidents/{id}/correlation-overrides":                       auditExplicit(auditFacetMutation, "incident.correlation_override_create"),
	"POST /v1/incidents/{id}/correlation-overrides/{override_id}/reverse": auditExplicit(auditFacetMutation, "incident.correlation_override_reverse"),
	"GET /v1/incident-shares/{id}":                                        auditExplicit(auditFacetSensitiveRead, "incident.share_read"),
	"DELETE /v1/incident-shares/{id}":                                     auditExplicit(auditFacetMutation, "incident.share_revoke"),
	"GET /v1/egress-allowlist":                                            auditWrapped(auditFacetSensitiveRead),
	"POST /v1/egress-allowlist":                                           auditExplicit(auditFacetMutation, "egress.allowlist_add"),
	"DELETE /v1/egress-allowlist/{id}":                                    auditExplicit(auditFacetMutation, "egress.allowlist_remove"),
	"PATCH /v1/incidents/{id}":                                            auditExplicit(auditFacetMutation, "incident.resolve|incident.reopen|incident.take|incident.release|alert.acknowledge|alert.unacknowledge"),
	"GET /v1/oncall/status":                                               auditWrapped(auditFacetSensitiveRead),
	"POST /v1/oncall/test":                                                auditExplicit(auditFacetMutation, "notify.test_delivery"),
	"GET /v1/hierarchy":                                                   auditWrapped(auditFacetSensitiveRead),
	"POST /v1/hierarchy/orgs":                                             auditExplicit(auditFacetMutation, "directory.hierarchy_org_create"),
	"POST /v1/hierarchy/orgs/{id}/teams":                                  auditExplicit(auditFacetMutation, "directory.hierarchy_team_create"),
	"POST /v1/hierarchy/teams/{id}/projects":                              auditExplicit(auditFacetMutation, "directory.hierarchy_project_create"),
	"GET /v1/isolation/status":                                            auditWrapped(auditFacetSensitiveRead),
	"GET /v1/changes":                                                     auditWrapped(auditFacetSensitiveRead),
	"GET /v1/changes/{id}/effects":                                        auditWrapped(auditFacetSensitiveRead),
	"GET /v1/bgp/events":                                                  auditWrapped(auditFacetSensitiveRead),
	"GET /v1/bgp/routers":                                                 auditWrapped(auditFacetSensitiveRead),
	"DELETE /v1/bgp/routers/{id}":                                         auditWrapped(auditFacetMutation),
	"GET /v1/bgp/routes":                                                  auditWrapped(auditFacetSensitiveRead),
	"GET /v1/bgp/sessions/{router_id}":                                    auditWrapped(auditFacetSensitiveRead),
	"GET /v1/bgp/visibility":                                              auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/bgp/visibility":                                              auditWrapped(auditFacetMutation),
	"GET /v1/bgp/visibility/{id}":                                         auditWrapped(auditFacetSensitiveRead),
	"GET /v1/bgp/visibility/{id}/paths":                                   auditWrapped(auditFacetSensitiveRead),
	"GET /v1/bgp/visibility/{id}/rpki-posture":                            auditWrapped(auditFacetSensitiveRead),
	"DELETE /v1/bgp/visibility/{id}":                                      auditWrapped(auditFacetMutation),
	"GET /v1/devices":                                                     auditWrapped(auditFacetSensitiveRead),
	"GET /v1/device/metrics":                                              auditWrapped(auditFacetSensitiveRead),
	"GET /v1/device/interface-outlook":                                    auditWrapped(auditFacetSensitiveRead),
	"GET /v1/device/physical-inventory":                                   auditWrapped(auditFacetSensitiveRead),
	"GET /v1/device/neighbors":                                            auditWrapped(auditFacetSensitiveRead),
	"GET /v1/device/collection-outcomes":                                  auditWrapped(auditFacetSensitiveRead),
	"GET /v1/device/identity-conflicts":                                   auditWrapped(auditFacetSensitiveRead),
	"GET /v1/device/syslog":                                               auditWrapped(auditFacetSensitiveRead),
	"GET /v1/device/syslog/patterns":                                      auditWrapped(auditFacetSensitiveRead),
	"GET /v1/device/traps":                                                auditWrapped(auditFacetSensitiveRead),
	"POST /v1/device/syslog":                                              auditExplicit(auditFacetMutation, "device.syslog_ingest"),
	"GET /v1/device/configs":                                              auditWrapped(auditFacetSensitiveRead),
	"POST /v1/device/configs":                                             auditExplicit(auditFacetMutation, "device.config_archive"),
	"GET /v1/device/config-policy":                                        auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/device/config-policy":                                        auditExplicit(auditFacetMutation, "device.config_policy.updated"),
	"GET /v1/device/configs/{id}/policy-evaluation":                       auditWrapped(auditFacetSensitiveRead),
	"GET /v1/ebpf/service-map":                                            auditWrapped(auditFacetSensitiveRead),
	"GET /v1/notification-channels":                                       auditWrapped(auditFacetSensitiveRead),
	"POST /v1/notification-channels":                                      auditExplicit(auditFacetMutation, "notification.channel_create"),
	"PUT /v1/notification-channels/{id}":                                  auditExplicit(auditFacetMutation, "notification.channel_update"),
	"DELETE /v1/notification-channels/{id}":                               auditExplicit(auditFacetMutation, "notification.channel_delete"),
	"POST /v1/notification-channels/{id}/test":                            auditExplicit(auditFacetMutation, "notification.channel_test"),
	"GET /v1/flow-senders":                                                auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/flow-senders/{address}":                                      auditExplicit(auditFacetMutation, "flow.sender_save"),
	"DELETE /v1/flow-senders/{address}":                                   auditExplicit(auditFacetMutation, "flow.sender_remove"),
	"POST /v1/flow-senders/work":                                          auditExplicit(auditFacetMutation, "flow.senders_collect"),
	"GET /v1/flows/ingest-quality":                                        auditWrapped(auditFacetSensitiveRead),
	"GET /v1/flows/top":                                                   auditWrapped(auditFacetSensitiveRead),
	"GET /v1/flows/capacity":                                              auditWrapped(auditFacetSensitiveRead),
	"GET /v1/flows/capacity/agreements":                                   auditWrapped(auditFacetSensitiveRead),
	"POST /v1/flows/capacity/agreements":                                  auditExplicit(auditFacetMutation, "flow.capacity.agreement.save"),
	"GET /v1/flows/capacity/agreements/{id}":                              auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/flows/capacity/agreements/{id}":                              auditExplicit(auditFacetMutation, "flow.capacity.agreement.save"),
	"DELETE /v1/flows/capacity/agreements/{id}":                           auditExplicit(auditFacetMutation, "flow.capacity.agreement.delete"),
	"GET /v1/flows/capacity/agreements/{id}/revisions":                    auditWrapped(auditFacetSensitiveRead),
	"POST /v1/flows/capacity/agreements/{id}/check":                       auditWrapped(auditFacetSensitiveRead),
	"POST /v1/flows/capacity/agreements/{id}/sla":                         auditWrapped(auditFacetSensitiveRead),
	"POST /v1/flows/capacity/sla-claims":                                  auditWrapped(auditFacetSensitiveRead),
	"POST /v1/flows/capacity/forecast":                                    auditWrapped(auditFacetSensitiveRead),
	"POST /v1/flows/peering-estimate":                                     auditWrapped(auditFacetSensitiveRead),
	"POST /v1/flows/routing-transfer-estimate":                            auditWrapped(auditFacetSensitiveRead),
	"GET /v1/flows/anomalies":                                             auditWrapped(auditFacetSensitiveRead),
	"GET /v1/otlp/traces":                                                 auditWrapped(auditFacetSensitiveRead),
	"GET /v1/otlp/logs":                                                   auditWrapped(auditFacetSensitiveRead),
	"GET /v1/otlp-tokens":                                                 auditWrapped(auditFacetSensitiveRead),
	"POST /v1/otlp-tokens":                                                auditExplicit(auditFacetMutation, "security.otlp_token_create"),
	"DELETE /v1/otlp-tokens/{id}":                                         auditExplicit(auditFacetMutation, "security.otlp_token_revoke"),
	"GET /v1/cost/links":                                                  auditWrapped(auditFacetSensitiveRead),
	"POST /v1/cost/links":                                                 auditExplicit(auditFacetMutation, "cost.link_create"),
	"PUT /v1/cost/links/{id}":                                             auditExplicit(auditFacetMutation, "cost.link_update"),
	"DELETE /v1/cost/links/{id}":                                          auditExplicit(auditFacetMutation, "cost.link_delete"),
	"GET /v1/otlp-export":                                                 auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/otlp-export":                                                 auditExplicit(auditFacetMutation, "otlp.export_update"),
	"DELETE /v1/otlp-export":                                              auditExplicit(auditFacetMutation, "otlp.export_delete"),
	"POST /v1/otlp-export/test":                                           auditExplicit(auditFacetMutation, "otlp.export_test"),
	"GET /v1/grafana/api/v1/query":                                        auditWrapped(auditFacetSensitiveRead),
	"POST /v1/grafana/api/v1/query":                                       auditWrapped(auditFacetSensitiveRead),
	"GET /v1/grafana/api/v1/query_range":                                  auditWrapped(auditFacetSensitiveRead),
	"POST /v1/grafana/api/v1/query_range":                                 auditWrapped(auditFacetSensitiveRead),
	"GET /v1/grafana/api/v1/series":                                       auditWrapped(auditFacetSensitiveRead),
	"POST /v1/grafana/api/v1/series":                                      auditWrapped(auditFacetSensitiveRead),
	"GET /v1/grafana/api/v1/labels":                                       auditWrapped(auditFacetSensitiveRead),
	"POST /v1/grafana/api/v1/labels":                                      auditWrapped(auditFacetSensitiveRead),
	"GET /v1/grafana/api/v1/label/{name}/values":                          auditWrapped(auditFacetSensitiveRead),
	"GET /v1/grafana/api/v1/status/buildinfo":                             auditWrapped(auditFacetSensitiveRead),
	"GET /v1/grafana/api/v1/metadata":                                     auditWrapped(auditFacetSensitiveRead),
	"GET /v1/prometheus/federate":                                         auditWrapped(auditFacetExport),
	"POST /v1/prometheus/write":                                           auditWrapped(auditFacetMutation),
	"GET /v1/results/latest":                                              auditWrapped(auditFacetSensitiveRead),
	"GET /v1/results/history":                                             auditWrapped(auditFacetSensitiveRead),
	"GET /v1/coverage/vantages":                                           auditWrapped(auditFacetSensitiveRead),
	"GET /v1/coverage/debt":                                               auditWrapped(auditFacetSensitiveRead),
	"GET /v1/endpoints":                                                   auditWrapped(auditFacetSensitiveRead),
	"GET /v1/inventory/views":                                             auditWrapped(auditFacetSensitiveRead),
	"POST /v1/inventory/views":                                            auditExplicit(auditFacetMutation, "inventory.view.create"),
	"GET /v1/inventory/views/{id}":                                        auditWrapped(auditFacetSensitiveRead),
	"DELETE /v1/inventory/views/{id}":                                     auditExplicit(auditFacetMutation, "inventory.view.delete"),
	"GET /v1/explorer/flow-views":                                         auditWrapped(auditFacetSensitiveRead),
	"POST /v1/explorer/flow-views":                                        auditWrapped(auditFacetMutation),
	"GET /v1/explorer/flow-views/{id}":                                    auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/explorer/flow-views/{id}":                                    auditWrapped(auditFacetMutation),
	"DELETE /v1/explorer/flow-views/{id}":                                 auditWrapped(auditFacetMutation),
	"PUT /v1/explorer/flow-views/{id}/preferences":                        auditWrapped(auditFacetMutation),
	"POST /v1/explorer/flow-views/{id}/query":                             auditWrapped(auditFacetSensitiveRead),
	"POST /v1/explorer/flow-views/{id}/field-comparison":                  auditWrapped(auditFacetSensitiveRead),
	"POST /v1/explorer/flow-views/{id}/ddos-assessment":                   auditWrapped(auditFacetSensitiveRead),
	"POST /v1/explorer/flow-views/{id}/subscriber-usage":                  auditWrapped(auditFacetSensitiveRead),
	"GET /v1/explorer/flow-filters":                                       auditWrapped(auditFacetSensitiveRead),
	"POST /v1/explorer/flow-filters":                                      auditWrapped(auditFacetMutation),
	"GET /v1/explorer/flow-filters/{id}":                                  auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/explorer/flow-filters/{id}":                                  auditWrapped(auditFacetMutation),
	"DELETE /v1/explorer/flow-filters/{id}":                               auditWrapped(auditFacetMutation),
	"GET /v1/explorer/schema":                                             auditWrapped(auditFacetSensitiveRead),
	"POST /v1/explorer/query":                                             auditWrapped(auditFacetSensitiveRead),
	"GET /v1/explorer/flow-snapshots/{id}/csv":                            auditExplicit(auditFacetExport, "flow.snapshot.csv_export"),
	"POST /v1/explorer/compare":                                           auditWrapped(auditFacetSensitiveRead),
	"GET /v1/tls/posture":                                                 auditWrapped(auditFacetSensitiveRead),
	"GET /v1/siem/status":                                                 auditWrapped(auditFacetSensitiveRead),
	"GET /v1/threat/detections":                                           auditWrapped(auditFacetSensitiveRead),
	"GET /v1/threat/intel/status":                                         auditWrapped(auditFacetSensitiveRead),
	"GET /v1/threat/rules":                                                auditWrapped(auditFacetSensitiveRead),
	"GET /v1/threat/mutes":                                                auditWrapped(auditFacetSensitiveRead),
	"POST /v1/threat/mutes":                                               auditExplicit(auditFacetMutation, "threat.mute"),
	"DELETE /v1/threat/mutes/{id}":                                        auditExplicit(auditFacetMutation, "threat.unmute"),
	"GET /v1/opendata/enrichment":                                         auditWrapped(auditFacetSensitiveRead),
	"GET /v1/opendata/networks":                                           auditWrapped(auditFacetSensitiveRead),
	"GET /v1/flows/peering-candidates":                                    auditWrapped(auditFacetSensitiveRead),
	"GET /v1/cmdb/lookup":                                                 auditWrapped(auditFacetSensitiveRead),
	"GET /v1/secrets/health":                                              auditWrapped(auditFacetSensitiveRead),
	"GET /v1/topology":                                                    auditWrapped(auditFacetSensitiveRead),
	"GET /v1/cost/summary":                                                auditWrapped(auditFacetSensitiveRead),
	"GET /v1/cost/maps":                                                   auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/cost/maps":                                                   auditExplicit(auditFacetMutation, "cost.maps_update"),
	"POST /v1/cost/bill-check":                                            auditWrapped(auditFacetSensitiveRead),
	"GET /v1/slos":                                                        auditWrapped(auditFacetSensitiveRead),
	"GET /v1/compliance":                                                  auditWrapped(auditFacetSensitiveRead),
	"GET /v1/compliance/evidence":                                         auditWrapped(auditFacetExport),
	"GET /v1/compliance/auditor-bundle":                                   auditWrapped(auditFacetExport),
	"GET /v1/slos/openslo":                                                auditWrapped(auditFacetExport),
	"GET /v1/compliance/policies":                                         auditWrapped(auditFacetSensitiveRead),
	"POST /v1/compliance/policies":                                        auditExplicit(auditFacetMutation, "segmentation.create"),
	"GET /v1/compliance/policies/{name}":                                  auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/compliance/policies/{name}":                                  auditExplicit(auditFacetMutation, "segmentation.update"),
	"DELETE /v1/compliance/policies/{name}":                               auditExplicit(auditFacetMutation, "segmentation.delete"),
	"GET /v1/slos/definitions":                                            auditWrapped(auditFacetSensitiveRead),
	"POST /v1/slos/definitions":                                           auditExplicit(auditFacetMutation, "slo.create"),
	"GET /v1/slos/definitions/{name}":                                     auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/slos/definitions/{name}":                                     auditExplicit(auditFacetMutation, "slo.update"),
	"DELETE /v1/slos/definitions/{name}":                                  auditExplicit(auditFacetMutation, "slo.delete"),
	"GET /v1/outages":                                                     auditWrapped(auditFacetSensitiveRead),
	"GET /v1/rum":                                                         auditWrapped(auditFacetSensitiveRead),
	"GET /v1/carbon":                                                      auditWrapped(auditFacetSensitiveRead),
	"GET /v1/editions":                                                    auditWrapped(auditFacetSensitiveRead),
	"GET /v1/lifecycle/export":                                            auditWrapped(auditFacetExport),
	"POST /v1/lifecycle/subjects/export":                                  auditWrapped(auditFacetExport),
	"POST /v1/lifecycle/subjects/erase":                                   auditWrapped(auditFacetMutation),
	"GET /v1/lifecycle/retention":                                         auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/lifecycle/retention":                                         auditExplicit(auditFacetMutation, "lifecycle.retention_set"),
	"POST /v1/lifecycle/erase":                                            auditWrapped(auditFacetMutation),
	"GET /v1/lifecycle/prospect":                                          auditWrapped(auditFacetSensitiveRead),
	"POST /v1/lifecycle/prospect":                                         auditExplicit(auditFacetMutation, prospectCreatedAudit),
	"POST /v1/lifecycle/prospect/convert":                                 auditExplicit(auditFacetMutation, prospectConvertedAudit),
	"POST /v1/lifecycle/prospect/revoke-consent":                          auditExplicit(auditFacetMutation, prospectRevokedAudit),
	"GET /v1/lifecycle/prospect/provider-access":                          auditWrapped(auditFacetSensitiveRead),
	"POST /v1/lifecycle/prospect/provider-access":                         auditExplicit(auditFacetMutation, prospectProviderAccessAudit),
	"GET /v1/security/keys":                                               auditWrapped(auditFacetSensitiveRead),
	"GET /v1/api-tokens":                                                  auditWrapped(auditFacetSensitiveRead),
	"POST /v1/api-tokens":                                                 auditExplicit(auditFacetMutation, "apitoken.create"),
	"DELETE /v1/api-tokens/{id}":                                          auditExplicit(auditFacetMutation, "apitoken.revoke"),
	"GET /v1/fairness":                                                    auditWrapped(auditFacetSensitiveRead),
	"GET /v1/governance/policy":                                           auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/governance/policy":                                           auditExplicit(auditFacetMutation, governancePolicyAuditAction),
	"GET /v1/ai/consent":                                                  auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/ai/consent":                                                  auditExplicit(auditFacetMutation, aiConsentAuditAction),
	"GET /v1/public-data":                                                 auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/public-data/{source}":                                        auditExplicit(auditFacetMutation, publicDataAuditAction),
	"GET /v1/ebpf/l7-capture-policy":                                      auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/ebpf/l7-capture-policy":                                      auditExplicit(auditFacetMutation, l7CapturePolicyAuditAction),
	"GET /v1/diagnostics":                                                 auditWrapped(auditFacetSensitiveRead),
	"GET /v1/diagnostics/bundle":                                          auditWrapped(auditFacetExport),
	"GET /v1/remediation/proposals":                                       auditWrapped(auditFacetOperational),
	"POST /v1/remediation/proposals":                                      auditWrapped(auditFacetOperational),
	"GET /v1/remediation/rtbh-templates":                                  auditWrapped(auditFacetOperational),
	"POST /v1/remediation/rtbh-preview":                                   auditWrapped(auditFacetOperational),
	"POST /v1/remediation/rtbh-proposals":                                 auditWrapped(auditFacetOperational),
	"POST /v1/remediation/flowspec-preview":                               auditWrapped(auditFacetOperational),
	"POST /v1/remediation/flowspec-proposals":                             auditWrapped(auditFacetOperational),
	"GET /v1/remediation/proposals/{id}/flowspec-review":                  auditWrapped(auditFacetOperational),
	"POST /v1/remediation/proposals/{id}/flowspec-qualification":          auditWrapped(auditFacetOperational),
	"POST /v1/remediation/proposals/{id}/flowspec-approve":                auditWrapped(auditFacetOperational),
	"POST /v1/remediation/diversion-preview":                              auditWrapped(auditFacetOperational),
	"POST /v1/remediation/routing-transfer-dry-run":                       auditWrapped(auditFacetSensitiveRead),
	"POST /v1/remediation/routing-transfer-reviews":                       auditWrapped(auditFacetOperational),
	"GET /v1/remediation/routing-transfer-reviews/{id}":                   auditWrapped(auditFacetSensitiveRead),
	"POST /v1/remediation/routing-transfer-reviews/{id}/approve":          auditWrapped(auditFacetOperational),
	"GET /v1/remediation/routing-transfer-reviews/{id}/rollback":          auditWrapped(auditFacetSensitiveRead),
	"POST /v1/remediation/routing-transfer-reviews/{id}/withdraw":         auditWrapped(auditFacetOperational),
	"POST /v1/remediation/diversion-proposals":                            auditWrapped(auditFacetOperational),
	"GET /v1/remediation/proposals/{id}/diversion-review":                 auditWrapped(auditFacetSensitiveRead),
	"POST /v1/remediation/proposals/{id}/diversion-approve":               auditWrapped(auditFacetOperational),
	"GET /v1/remediation/proposals/{id}/flowspec-handoff":                 auditWrapped(auditFacetSensitiveRead),
	"POST /v1/remediation/proposals/{id}/flowspec-withdraw":               auditWrapped(auditFacetOperational),
	"GET /v1/remediation/proposals/{id}":                                  auditWrapped(auditFacetOperational),
	"GET /v1/remediation/proposals/{id}/routing-review":                   auditWrapped(auditFacetOperational),
	"POST /v1/remediation/proposals/{id}/approve":                         auditWrapped(auditFacetOperational),
	"POST /v1/remediation/proposals/{id}/reject":                          auditWrapped(auditFacetOperational),
	"POST /v1/security/keys/rotate":                                       auditExplicit(auditFacetOperational, "security.key_rotate"),
	"POST /v1/topology/whatif":                                            auditWrapped(auditFacetOperational),
	"GET /v1/topology/whatif/export":                                      auditWrapped(auditFacetExport),
	"GET /v1/incidents/{id}/cis":                                          auditWrapped(auditFacetSensitiveRead),
	"GET /v1/agents/{id}/ci":                                              auditWrapped(auditFacetSensitiveRead),
	"POST /v1/ai/ask":                                                     auditExplicit(auditFacetSensitiveRead, "ai.ask"),
	"POST /v1/ai/feedback":                                                auditExplicit(auditFacetMutation, "ai.feedback"),
	"POST /v1/ai/author":                                                  auditExplicit(auditFacetSensitiveRead, "ai.author"),
	"POST /v1/ai/discover":                                                auditWrapped(auditFacetOperational),
	"GET /v1/abac/policies":                                               auditWrapped(auditFacetSensitiveRead),
	"POST /v1/abac/policies":                                              auditExplicit(auditFacetMutation, "abac.policy_create"),
	"DELETE /v1/abac/policies/{id}":                                       auditExplicit(auditFacetMutation, "abac.policy_delete"),
	"GET /v1/identity/settings":                                           auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/identity/settings":                                           auditExplicit(auditFacetMutation, "identity.idp_update"),
	"GET /v1/identity/saml":                                               auditWrapped(auditFacetSensitiveRead),
	"PUT /v1/identity/saml":                                               auditExplicit(auditFacetMutation, "identity.saml_update"),
	"DELETE /v1/identity/saml":                                            auditExplicit(auditFacetMutation, "identity.saml_delete"),
	"GET /v1/directory/scim-tokens":                                       auditWrapped(auditFacetSensitiveRead),
	"POST /v1/directory/scim-tokens":                                      auditExplicit(auditFacetMutation, "directory.scim_token_create"),
	"DELETE /v1/directory/scim-tokens/{id}":                               auditExplicit(auditFacetMutation, "directory.scim_token_revoke"),
	"GET /v1/directory/users":                                             auditWrapped(auditFacetSensitiveRead),
	"POST /v1/directory/users":                                            auditExplicit(auditFacetMutation, "directory.user_create"),
	"GET /v1/directory/roles":                                             auditWrapped(auditFacetSensitiveRead),
	"POST /v1/directory/users/{id}/roles":                                 auditExplicit(auditFacetMutation, "directory.role_bind"),
	"DELETE /v1/directory/users/{id}/roles/{role}":                        auditExplicit(auditFacetMutation, "directory.role_unbind"),
	"POST /v1/a2a/sessions":                                               auditExplicit(auditFacetOperational, "a2a.session.start"),
	"GET /v1/a2a/mesh":                                                    auditWrapped(auditFacetOperational),
	"POST /v1/a2a/mesh":                                                   auditExplicit(auditFacetOperational, "a2a.mesh.start"),
	"GET /v1/rollouts":                                                    auditWrapped(auditFacetOperational),
	"POST /v1/rollouts":                                                   auditExplicit(auditFacetOperational, "rollout.create"),
	"GET /v1/rollouts/{id}":                                               auditWrapped(auditFacetOperational),
	"POST /v1/rollouts/{id}/advance":                                      auditExplicit(auditFacetOperational, "rollout.advance"),
	"POST /v1/rollouts/{id}/verify":                                       auditExplicit(auditFacetOperational, "rollout.verify"),
	"POST /v1/rollouts/{id}/halt":                                         auditExplicit(auditFacetOperational, "rollout.halt"),
	"POST /v1/rollouts/{id}/resume":                                       auditExplicit(auditFacetOperational, "rollout.resume"),
}
