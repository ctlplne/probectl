// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/canary"
	"github.com/ctlplne/probectl/internal/httpbody"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
	"github.com/ctlplne/probectl/internal/usage"
	"github.com/ctlplne/probectl/internal/version"
)

// apiRoute binds a method+pattern to a handler. This table is the single source
// of truth for routing AND the OpenAPI-matches-handlers check (no undocumented
// routes — CONTRIBUTING.md).
type apiRoute struct {
	Method  string
	Pattern string
	Handler apiHandler
	// Permission is the RBAC permission key the caller must hold (within its
	// tenant) to reach the route. Empty means "authenticated, no specific
	// permission" (e.g. /v1/me). The tenant boundary is always enforced first.
	Permission string
}

func (s *Server) apiRoutes() []apiRoute {
	routes := []apiRoute{
		{http.MethodGet, "/v1/tests", s.handleListTests, permTestRead},
		{http.MethodPost, "/v1/tests", s.handleCreateTest, permTestWrite},
		{http.MethodGet, "/v1/tests/{id}", s.handleGetTest, permTestRead},
		{http.MethodPut, "/v1/tests/{id}", s.handleUpdateTest, permTestWrite},
		{http.MethodDelete, "/v1/tests/{id}", s.handleDeleteTest, permTestWrite},
		{http.MethodGet, "/v1/tests/bundle", s.handleTestBundle, permTestRead},
		{http.MethodPost, "/v1/tests/{id}/runs", s.handleCreateInstantTestRun, permTestWrite},
		{http.MethodGet, "/v1/test-runs/{id}", s.handleGetInstantTestRun, permTestRead},
		{http.MethodGet, "/v1/test-runs/{id}/events", s.handleStreamInstantTestRun, permTestRead},
		{http.MethodGet, "/v1/coverage/vantages", s.handleCoverageMatrix, permTestRead},
		{http.MethodGet, "/v1/coverage/debt", s.handleCoverageDebt, permTestRead},
		{http.MethodGet, "/v1/tests/{id}/path", s.handleGetPath, permTestRead},
		{http.MethodPost, "/v1/tests/{id}/path", s.handleDiscoverPath, permTestWrite},
		{http.MethodGet, "/v1/tests/{id}/path/history", s.handleGetPathHistory, permTestRead},
		{http.MethodGet, "/v1/tests/{id}/path/vantages", s.handleGetPathVantages, permTestRead},
		{http.MethodGet, "/v1/tests/{id}/path/overlay", s.handleGetPathOverlay, permTestRead},
		{http.MethodGet, "/v1/agents", s.handleListAgents, permAgentRead},
		{http.MethodGet, "/v1/onboarding/progress", s.handleOnboardingProgress, permAgentRead},
		{http.MethodPost, "/v1/agents/enroll-tokens", s.handleMintEnrollToken, permAgentWrite},
		{http.MethodPost, "/v1/collectors/register", s.handleRegisterCollector, permAgentWrite},
		{http.MethodPost, "/v1/agents/{id}/revoke", s.handleRevokeAgent, permAgentWrite},
		{http.MethodGet, "/v1/agents/{id}", s.handleGetAgent, permAgentRead},
		{http.MethodPatch, "/v1/agents/{id}", s.handlePatchAgent, permAgentWrite},
		{http.MethodDelete, "/v1/agents/{id}", s.handleDeleteAgent, permAgentWrite},
		{http.MethodGet, "/v1/incidents", s.handleListIncidents, permIncidentRead},
		{http.MethodGet, "/v1/incidents/{id}", s.handleGetIncident, permIncidentRead},
		{http.MethodPost, "/v1/incidents/{id}/impact", s.handleIncidentImpact, permIncidentRead},
		{http.MethodGet, "/v1/incidents/{id}/ddos-report", s.handleIncidentDDoSReport, permIncidentRead},
		{http.MethodPost, "/v1/incidents/{id}/verdict", s.handleIncidentVerdict, permIncidentRead},
		{http.MethodGet, "/v1/incidents/{id}/changes", s.handleIncidentChanges, permIncidentRead},
		{http.MethodGet, "/v1/incidents/{id}/journal", s.handleListIncidentJournal, permIncidentRead},
		{http.MethodPost, "/v1/incidents/{id}/journal", s.handleAppendIncidentJournal, permIncidentWrite},
		{http.MethodPost, "/v1/incidents/{id}/shares", s.handleCreateIncidentShare, permIncidentRead},
		{http.MethodPost, "/v1/incidents/{id}/exports", s.handleExportIncidentEvidence, permIncidentRead},
		{http.MethodPost, "/v1/incidents/{id}/drafts", s.handleIncidentDraft, permIncidentRead},
		{http.MethodPost, "/v1/incidents/{id}/correlation-overrides", s.handleCreateIncidentCorrelationOverride, permIncidentWrite},
		{http.MethodPost, "/v1/incidents/{id}/correlation-overrides/{override_id}/reverse", s.handleReverseIncidentCorrelationOverride, permIncidentWrite},
		{http.MethodGet, "/v1/incident-shares/{id}", s.handleGetIncidentShare, permIncidentRead},
		{http.MethodDelete, "/v1/incident-shares/{id}", s.handleRevokeIncidentShare, permIncidentWrite},
		{http.MethodGet, "/v1/egress-allowlist", s.handleListEgressAllowlist, permAlertRead},
		{http.MethodPost, "/v1/egress-allowlist", s.handleAddEgressAllowlist, permTestAllowPrivate},
		{http.MethodDelete, "/v1/egress-allowlist/{id}", s.handleRemoveEgressAllowlist, permTestAllowPrivate},
		{http.MethodPatch, "/v1/incidents/{id}", s.handlePatchIncident, permIncidentWrite},
		{http.MethodGet, "/v1/oncall/status", s.handleOncallStatus, permIncidentRead},
		{http.MethodPost, "/v1/oncall/test", s.handleOncallTest, permIncidentWrite},
		{http.MethodGet, "/v1/hierarchy", s.handleGetHierarchy, permOrgRead},
		{http.MethodPost, "/v1/hierarchy/orgs", s.handleCreateOrganization, permOrgWrite},
		{http.MethodPost, "/v1/hierarchy/orgs/{id}/teams", s.handleCreateTeam, permOrgWrite},
		{http.MethodPost, "/v1/hierarchy/teams/{id}/projects", s.handleCreateProject, permOrgWrite},
		{http.MethodGet, "/v1/isolation/status", s.handleIsolationStatus, permTenantRead},
		{http.MethodGet, "/v1/changes", s.handleListChanges, permChangeRead},
		{http.MethodGet, "/v1/changes/{id}/effects", s.handleChangeEffects, permChangeRead},
		{http.MethodGet, "/v1/entities", s.handleListEntities, ai.PermEntitiesRead},
		{http.MethodPost, "/v1/entities", s.handleCreateCanonicalEntity, permAgentWrite},
		{http.MethodPut, "/v1/entities/{id}/network-prefix", s.handleSetEntityNetworkPrefix, permAgentWrite},
		{http.MethodGet, "/v1/entities/resolve", s.handleResolveEntity, ai.PermEntitiesRead},
		{http.MethodGet, "/v1/entities/{id}/evidence", s.handleListEntityEvidence, ai.PermEntitiesRead},
		{http.MethodGet, "/v1/entities/{id}/resolver-dns-coverage", s.handleResolverDNSCoverage, ai.PermEntitiesRead},
		{http.MethodGet, "/v1/entities/{id}/links", s.handleListEntityLinks, ai.PermEntitiesRead},
		{http.MethodGet, "/v1/entities/{id}", s.handleGetEntity, ai.PermEntitiesRead},
		{http.MethodPost, "/v1/entity-contexts", s.handleCreateEntityContext, permAgentWrite},
		{http.MethodGet, "/v1/entity-contexts", s.handleListEntityContexts, ai.PermEntitiesRead},
		{http.MethodPost, kubernetesSourcePath, s.handleCreateKubernetesInventorySource, permAgentWrite},
		{http.MethodDelete, kubernetesSourceIDPath, s.handleRevokeKubernetesInventorySource, permAgentWrite},
		{http.MethodPost, "/v1/nms-imports/sources", s.handleConfigureNMSImportSource, permNMSImportWrite},
		{http.MethodPost, "/v1/nms-imports/sources/{instance}/disable", s.handleDisableNMSImportSource, permNMSImportWrite},
		{http.MethodPost, "/v1/nms-imports/live-plans", s.handleStartNMSImportLivePlan, permNMSImportWrite},
		{http.MethodPost, "/v1/nms-imports/export-plans", s.handleStartNMSImportExportPlan, permNMSImportWrite},
		{http.MethodGet, "/v1/nms-imports/poll-proposals", s.handleListNMSImportPollProposals, permNMSImportRead},
		{http.MethodPost, "/v1/nms-imports/poll-target-preview", s.handlePreviewNMSImportPollTarget, permNMSImportRead},
		{http.MethodPost, "/v1/nms-imports/alert-target-preview", s.handlePreviewNMSImportAlertTarget, permNMSImportRead},
		{http.MethodPost, "/v1/nms-imports/alert-target-apply", s.handleApplyNMSImportAlertTarget, permNMSImportWrite},
		{http.MethodPost, "/v1/nms-imports/{id}/advance", s.handleAdvanceNMSImportLivePlan, permNMSImportWrite},
		{http.MethodPost, "/v1/nms-imports/{id}/export-pages", s.handleAppendNMSImportExportPage, permNMSImportWrite},
		{http.MethodPost, "/v1/nms-imports/{id}/export-seal", s.handleSealNMSImportExportPlan, permNMSImportWrite},
		{http.MethodPost, "/v1/nms-imports/{id}/verify-before-apply", s.handleVerifyNMSImportBeforeApply, permNMSImportWrite},
		{http.MethodPost, "/v1/nms-imports/{id}/apply", s.handleApplyNMSImportReview, permNMSImportWrite},
		{http.MethodGet, "/v1/nms-imports/{id}/rows", s.handleListNMSImportRows, permNMSImportRead},
		{http.MethodGet, "/v1/nms-imports/{id}/dry-run", s.handleListNMSImportDryRun, permNMSImportRead},
		{http.MethodPost, "/v1/nms-imports/{id}/review-choices", s.handleSetNMSImportReviewChoices, permNMSImportWrite},
		{http.MethodPost, "/v1/nms-imports/{id}/finalize-review", s.handleFinalizeNMSImportReview, permNMSImportWrite},
		{http.MethodPut, "/v1/entity-source-contexts", s.handleAssignEntitySource, permAgentWrite},
		{http.MethodGet, "/v1/entity-contexts/{context_id}/bgp-routing-bindings", s.handleBGPRoutingBindings, ai.PermEntitiesRead},
		{http.MethodPut, "/v1/entity-contexts/{context_id}/bgp-routing-bindings", s.handleBGPRoutingBindings, permAgentWrite},
		{http.MethodPut, "/v1/tests/{id}/entity-context", s.handleAssignPathTestContext, permAgentWrite},
		{http.MethodGet, "/v1/tests/{id}/path/entities", s.handleGetPathEntities, permTestRead},
		{http.MethodGet, "/v1/bgp/events", s.handleListBGPEvents, ai.PermEventsRead},
		{http.MethodGet, "/v1/bgp/routers", s.handleListBGPRouters, ai.PermEventsRead},
		{http.MethodDelete, "/v1/bgp/routers/{id}", s.handleRemoveBGPRouter, permAgentWrite},
		{http.MethodGet, "/v1/bgp/routes", s.handleBGPRoutes, ai.PermEventsRead},
		{http.MethodGet, "/v1/bgp/visibility", s.handleListBGPVisibility, ai.PermEventsRead},
		{http.MethodPut, "/v1/bgp/visibility", s.handleSaveBGPVisibility, permAlertWrite},
		{http.MethodGet, "/v1/bgp/visibility/{id}", s.handleGetBGPVisibility, ai.PermEventsRead},
		{http.MethodGet, "/v1/bgp/visibility/{id}/paths", s.handleBGPASPathHistory, ai.PermEventsRead},
		{http.MethodGet, "/v1/bgp/sessions/{router_id}", s.handleBMPSessionHistory, ai.PermEventsRead},
		{http.MethodGet, "/v1/bgp/visibility/{id}/rpki-posture", s.handleBGPRPKIPosture, ai.PermEventsRead},
		{http.MethodDelete, "/v1/bgp/visibility/{id}", s.handleDeleteBGPVisibility, permAlertWrite},
		{http.MethodGet, "/v1/ebpf/service-map", s.handleEBPFServiceMap, ai.PermTopologyRead},
		// D-43/D-64: the tenant's L7 capture redaction floor — a core setting.
		{http.MethodGet, "/v1/grafana/api/v1/query", s.handlePromQuery, ai.PermMetricsRead},
		{http.MethodPost, "/v1/grafana/api/v1/query", s.handlePromQuery, ai.PermMetricsRead},
		{http.MethodGet, "/v1/grafana/api/v1/query_range", s.handlePromQueryRange, ai.PermMetricsRead},
		{http.MethodPost, "/v1/grafana/api/v1/query_range", s.handlePromQueryRange, ai.PermMetricsRead},
		{http.MethodGet, "/v1/grafana/api/v1/series", s.handlePromSeries, ai.PermMetricsRead},
		{http.MethodPost, "/v1/grafana/api/v1/series", s.handlePromSeries, ai.PermMetricsRead},
		{http.MethodGet, "/v1/grafana/api/v1/labels", s.handlePromLabels, ai.PermMetricsRead},
		{http.MethodPost, "/v1/grafana/api/v1/labels", s.handlePromLabels, ai.PermMetricsRead},
		{http.MethodGet, "/v1/grafana/api/v1/label/{name}/values", s.handlePromLabelValues, ai.PermMetricsRead},
		{http.MethodGet, "/v1/grafana/api/v1/status/buildinfo", s.handlePromBuildInfo, ai.PermMetricsRead},
		{http.MethodGet, "/v1/grafana/api/v1/metadata", s.handlePromMetadata, ai.PermMetricsRead},
		{http.MethodGet, "/v1/prometheus/federate", s.handlePromFederate, ai.PermMetricsRead},
		{http.MethodPost, "/v1/prometheus/write", s.handlePromWrite, permMetricsWrite},
		{http.MethodGet, "/v1/results/latest", s.handleLatestResults, permTestRead},
		{http.MethodGet, "/v1/results/history", s.handleResultsHistory, permTestRead},
		{http.MethodGet, "/v1/endpoints", s.handleListEndpoints, permAgentRead},
		{http.MethodGet, "/v1/tls/posture", s.handleTLSPosture, permThreatRead},
		{http.MethodGet, "/v1/siem/status", s.handleSIEMStatus, permDiagnosticsRead},
		{http.MethodGet, "/v1/threat/detections", s.handleThreatDetections, permThreatRead},
		{http.MethodGet, "/v1/threat/intel/status", s.handleThreatIntelStatus, permThreatRead},
		{http.MethodGet, "/v1/threat/rules", s.handleThreatRules, permDiagnosticsRead},
		{http.MethodGet, "/v1/threat/mutes", s.handleListDetectionMutes, permThreatRead},
		{http.MethodPost, "/v1/threat/mutes", s.handleSaveDetectionMute, permAlertWrite},
		{http.MethodDelete, "/v1/threat/mutes/{id}", s.handleRemoveDetectionMute, permAlertWrite},
		{http.MethodGet, "/v1/opendata/enrichment", s.handleOpenDataEnrichment, permFlowRead},
		{http.MethodGet, "/v1/cmdb/lookup", s.handleCMDBLookup, permCMDBRead},
		{http.MethodGet, "/v1/secrets/health", s.handleSecretsHealth, permDiagnosticsRead},
		{http.MethodGet, "/v1/topology", s.handleTopology, ai.PermTopologyRead},
		{http.MethodGet, "/v1/cost/summary", s.handleCostSummary, ai.PermMetricsRead},
		{http.MethodGet, "/v1/compliance", s.handleCompliance, permThreatRead},
		{http.MethodGet, "/v1/compliance/evidence", s.handleComplianceEvidence, permAuditRead},
		// P7: the signed auditor bundle. Same permission as the evidence export
		// it contains — it is that document plus six more, not a wider grant.
		{http.MethodGet, "/v1/compliance/auditor-bundle", s.handleAuditorBundle, permAuditRead},
		{http.MethodGet, "/v1/outages", s.handleOutages, ai.PermMetricsRead},
		{http.MethodGet, "/v1/rum", s.handleRUM, ai.PermMetricsRead},
		{http.MethodGet, "/v1/carbon", s.handleCarbon, ai.PermMetricsRead},
		{http.MethodGet, "/v1/editions", s.handleEditions, permDiagnosticsRead},
		{http.MethodGet, "/v1/lifecycle/export", s.handleLifecycleExport, permLifecycleExp},
		{http.MethodPost, "/v1/lifecycle/subjects/export", s.handleLifecycleSubjectExport, permLifecycleExp},
		{http.MethodPost, "/v1/lifecycle/subjects/erase", s.handleLifecycleSubjectErase, permLifecycleErase},
		{http.MethodGet, "/v1/lifecycle/retention", s.handleLifecycleRetentionGet, permLifecycleErase},
		{http.MethodPut, "/v1/lifecycle/retention", s.handleLifecycleRetentionPut, permLifecycleErase},
		{http.MethodPost, "/v1/lifecycle/erase", s.handleLifecycleErase, permLifecycleErase},
		{http.MethodGet, "/v1/lifecycle/prospect", s.handleGetProspect, permLifecycleErase},
		{http.MethodPost, "/v1/lifecycle/prospect", s.handleStartProspect, permLifecycleErase},
		{http.MethodPost, "/v1/lifecycle/prospect/convert", s.handleConvertProspect, permLifecycleErase},
		{http.MethodPost, "/v1/lifecycle/prospect/revoke-consent", s.handleRevokeProspect, permLifecycleErase},
		{http.MethodGet, "/v1/lifecycle/prospect/provider-access", s.handleProspectProviderAccess, permLifecycleErase},
		{http.MethodPost, "/v1/lifecycle/prospect/provider-access", s.handleSetProspectProviderAccess, permLifecycleErase},
		{http.MethodGet, "/v1/security/keys", s.handleKeysStatus, permSecurityKeys},
		{http.MethodPost, "/v1/api-tokens", s.handleCreateAPIToken, permSecurityKeys},
		{http.MethodGet, "/v1/api-tokens", s.handleListAPITokens, permSecurityKeys},
		{http.MethodDelete, "/v1/api-tokens/{id}", s.handleRevokeAPIToken, permSecurityKeys},
		{http.MethodGet, "/v1/fairness", s.handleFairnessSelf, permFairnessRead},
		// AUD-12: the tenant admin's self-service governance policy surface
		// (ee-gated via `governance`; hidden 404 when unlicensed). Read/update the
		// calling tenant's OWN policy incl ai_remote_egress; the update is audited
		// in the tenant chain.
		{http.MethodGet, "/v1/diagnostics", s.handleDiagnostics, permDiagnosticsRead},
		{http.MethodGet, "/v1/diagnostics/bundle", s.handleDiagnosticsBundle, permDiagnosticsRead},
		{http.MethodPost, "/v1/security/keys/rotate", s.handleKeysRotate, permSecurityKeys},
		{http.MethodPost, "/v1/topology/whatif", s.handleWhatIf, ai.PermTopologyRead},
		{http.MethodGet, "/v1/topology/whatif/export", s.handleWhatIfExport, ai.PermTopologyRead},
		{http.MethodGet, "/v1/incidents/{id}/cis", s.handleIncidentCIs, permIncidentRead},
		{http.MethodGet, "/v1/agents/{id}/ci", s.handleAgentCI, permAgentRead},
		{http.MethodGet, "/v1/audit", s.handleListAudit, permAuditRead},
		{http.MethodGet, "/v1/audit/verify", s.handleVerifyAudit, permAuditRead},
		{http.MethodPost, irRevealRoutePattern, s.handleRevealIRAttribution, permIRInvestigate},
		{http.MethodPost, "/v1/ai/ask", s.handleAIAsk, permAIQuery},
		{http.MethodGet, "/v1/explorer/schema", s.handleExplorerSchema, permAIQuery},
		{http.MethodGet, "/v1/explorer/flow-views", s.handleListFlowViews, permAIQuery},
		{http.MethodPost, "/v1/explorer/flow-views", s.handleCreateFlowView, permFlowViewsWrite},
		{http.MethodGet, "/v1/explorer/flow-views/{id}", s.handleGetFlowView, permAIQuery},
		{http.MethodPut, "/v1/explorer/flow-views/{id}", s.handleUpdateFlowView, permFlowViewsWrite},
		{http.MethodDelete, "/v1/explorer/flow-views/{id}", s.handleDeleteFlowView, permFlowViewsWrite},
		{http.MethodPut, "/v1/explorer/flow-views/{id}/preferences", s.handleFlowViewPreference, permAIQuery},
		{http.MethodPost, "/v1/explorer/flow-views/{id}/query", s.handleRunFlowView, permAIQuery},
		{http.MethodPost, "/v1/explorer/flow-views/{id}/field-comparison", s.handleFlowFieldComparison, permAIQuery},
		{http.MethodPost, "/v1/explorer/flow-views/{id}/ddos-assessment", s.handleFlowDDoSAssessment, permAIQuery},
		{http.MethodPost, "/v1/explorer/flow-views/{id}/subscriber-usage", s.handleSubscriberUsage, permAIQuery},
		{http.MethodGet, "/v1/explorer/flow-filters", s.handleListFlowFilters, permAIQuery},
		{http.MethodPost, "/v1/explorer/flow-filters", s.handleCreateFlowFilter, permFlowFiltersWrite},
		{http.MethodGet, "/v1/explorer/flow-filters/{id}", s.handleGetFlowFilter, permAIQuery},
		{http.MethodPut, "/v1/explorer/flow-filters/{id}", s.handleUpdateFlowFilter, permFlowFiltersWrite},
		{http.MethodDelete, "/v1/explorer/flow-filters/{id}", s.handleDeleteFlowFilter, permFlowFiltersWrite},
		{http.MethodPost, "/v1/explorer/query", s.handleExplorerQuery, permAIQuery},
		{http.MethodGet, "/v1/explorer/flow-snapshots/{id}/csv", s.handleFlowSnapshotCSV, permAIQuery},
		{http.MethodPost, "/v1/explorer/compare", s.handleExplorerComparison, permAIQuery},
		{http.MethodPost, "/v1/ai/feedback", s.handleAIFeedback, permAIQuery},
		{http.MethodPost, "/v1/ai/author", s.handleAIAuthor, permTestWrite},
		{http.MethodPost, "/v1/ai/discover", s.handleAIDiscover, permTestWrite},
		{http.MethodGet, "/v1/abac/policies", s.handleListPolicies, permDirectoryRead},
		{http.MethodPost, "/v1/abac/policies", s.handleCreatePolicy, permDirectoryWrite},
		{http.MethodDelete, "/v1/abac/policies/{id}", s.handleDeletePolicy, permDirectoryWrite},
		{http.MethodGet, "/v1/identity/settings", s.handleTenantIDPGet, permDirectoryRead},
		{http.MethodPut, "/v1/identity/settings", s.handleTenantIDPPut, permDirectoryWrite},
		{http.MethodGet, "/v1/identity/saml", s.handleGetSAMLSettings, permDirectoryRead},
		{http.MethodPut, "/v1/identity/saml", s.handlePutSAMLSettings, permDirectoryWrite},
		{http.MethodDelete, "/v1/identity/saml", s.handleDeleteSAMLSettings, permDirectoryWrite},
		{http.MethodGet, "/v1/directory/scim-tokens", s.handleSCIMTokenList, permDirectoryRead},
		{http.MethodPost, "/v1/directory/scim-tokens", s.handleSCIMTokenCreate, permDirectoryWrite},
		{http.MethodDelete, "/v1/directory/scim-tokens/{id}", s.handleSCIMTokenRevoke, permDirectoryWrite},
		// DPR-027: tenant-scoped people & roles (the non-SCIM grant/revoke path).
		{http.MethodGet, "/v1/directory/users", s.handleDirectoryUserList, permDirectoryRead},
		{http.MethodPost, "/v1/directory/users", s.handleDirectoryUserCreate, permDirectoryWrite},
		{http.MethodGet, "/v1/directory/roles", s.handleDirectoryRoleList, permDirectoryRead},
		{http.MethodPost, "/v1/directory/users/{id}/roles", s.handleDirectoryRoleBind, permDirectoryWrite},
		{http.MethodDelete, "/v1/directory/users/{id}/roles/{role}", s.handleDirectoryRoleUnbind, permDirectoryWrite},
		{http.MethodPost, "/v1/a2a/sessions", s.handleStartA2ASession, permAgentWrite},
		{http.MethodGet, "/v1/a2a/mesh", s.handleGetA2AMesh, permAgentRead},
		{http.MethodPost, "/v1/a2a/mesh", s.handleStartA2AMesh, permAgentWrite},
		// OPS-002: staged rollout operator surface over the rollout engine.
		{http.MethodGet, "/v1/rollouts", s.handleListRollouts, permAgentRead},
		{http.MethodPost, "/v1/rollouts", s.handleCreateRollout, permAgentWrite},
		{http.MethodGet, "/v1/rollouts/{id}", s.handleGetRollout, permAgentRead},
		{http.MethodPost, "/v1/rollouts/{id}/advance", s.handleAdvanceRollout, permAgentWrite},
		{http.MethodPost, "/v1/rollouts/{id}/verify", s.handleVerifyRollout, permAgentWrite},
		{http.MethodPost, "/v1/rollouts/{id}/halt", s.handleHaltRollout, permAgentWrite},
		{http.MethodPost, "/v1/rollouts/{id}/resume", s.handleResumeRollout, permAgentWrite},
		// X14: durable tenant-scoped dashboards plus local report-inbox delivery.
		{http.MethodGet, "/v1/dashboard-report-schedules", s.handleListReportSchedules, permMetricsRead},
		{http.MethodPost, "/v1/dashboard-report-schedules", s.handleCreateReportSchedule, permMetricsWrite},
		{http.MethodPatch, "/v1/dashboard-report-schedules/{id}", s.handleUpdateReportSchedule, permMetricsWrite},
		// AUTHZ-28: generating a report PERSISTS an export artifact (auditFacetExport),
		// so it is a write, not a read — a viewer with only metrics.read must not be able
		// to persist unbounded artifacts (docs/guardrails.md G7-5).
		{http.MethodPost, "/v1/dashboard-reports", s.handleGenerateDashboardReport, permMetricsWrite},
		{http.MethodGet, "/v1/dashboard-report-artifacts", s.handleListDashboardReportArtifacts, permMetricsRead},
		{http.MethodGet, "/v1/dashboard-report-artifacts/{id}", s.handleDownloadDashboardReportArtifact, permMetricsRead},
		{http.MethodGet, "/v1/me", s.handleMe, ""},
	}
	routes = append(routes, s.dashboardRoutes()...)
	routes = append(routes, s.deviceRoutes()...)
	routes = append(routes, s.alertRoutes()...)
	routes = append(routes, s.remediationRoutes()...)
	routes = append(routes, s.flowRoutes()...)
	routes = append(routes, s.tagRoutes()...)
	routes = append(routes, s.sloRoutes()...)
	routes = append(routes, s.costMapsRoutes()...)
	routes = append(routes, s.costLinkRoutes()...)
	routes = append(routes, s.segmentationPolicyRoutes()...)
	routes = append(routes, s.governanceRoutes()...)
	routes = append(routes, s.otlpRoutes()...)
	routes = append(routes, s.inventoryViewRoutes()...)
	return append(routes, s.interfaceRoleRoutes()...)
}

// otlpRoutes serves OpenTelemetry coming in, which needs a token, and the tenant's test
// results going out.
func (s *Server) otlpRoutes() []apiRoute {
	return []apiRoute{
		{http.MethodGet, "/v1/otlp/traces", s.handleOTLPTraces, permMetricsRead},
		{http.MethodGet, "/v1/otlp/logs", s.handleOTLPLogs, permMetricsRead},
		{http.MethodGet, "/v1/otlp-tokens", s.handleOTLPTokenList, permMetricsRead},
		{http.MethodPost, "/v1/otlp-tokens", s.handleOTLPTokenCreate, permMetricsWrite},
		{http.MethodDelete, "/v1/otlp-tokens/{id}", s.handleOTLPTokenRevoke, permMetricsWrite},
		{http.MethodGet, "/v1/otlp-export", s.handleGetOTLPExport, permMetricsRead},
		{http.MethodPut, "/v1/otlp-export", s.handlePutOTLPExport, permMetricsWrite},
		{http.MethodDelete, "/v1/otlp-export", s.handleDeleteOTLPExport, permMetricsWrite},
		{http.MethodPost, "/v1/otlp-export/test", s.handleTestOTLPExport, permMetricsWrite},
	}
}

// inventoryViewRoutes serves what a user saved of a list: its filters, never its rows.
func (s *Server) inventoryViewRoutes() []apiRoute {
	return []apiRoute{
		{http.MethodGet, "/v1/inventory/views", s.handleListInventoryViews, permAgentRead},
		{http.MethodPost, "/v1/inventory/views", s.handleCreateInventoryView, permAgentWrite},
		{http.MethodGet, "/v1/inventory/views/{id}", s.handleGetInventoryView, permAgentRead},
		{http.MethodDelete, "/v1/inventory/views/{id}", s.handleDeleteInventoryView, permAgentWrite},
	}
}

// governanceRoutes serves a tenant's own data-handling answers. The first is
// the licensed policy (404 without it); the other two work on every edition.
func (s *Server) governanceRoutes() []apiRoute {
	return []apiRoute{
		{http.MethodGet, "/v1/governance/policy", s.handleGovernancePolicyGet, permGovernanceRead},
		{http.MethodPut, "/v1/governance/policy", s.handleGovernancePolicyPut, permGovernanceWrite},
		{http.MethodGet, "/v1/ai/consent", s.handleAIConsentGet, permGovernanceRead},
		{http.MethodPut, "/v1/ai/consent", s.handleAIConsentPut, permGovernanceWrite},
		{http.MethodGet, "/v1/public-data", s.handleListPublicData, permGovernanceRead},
		{http.MethodPut, "/v1/public-data/{source}", s.handleSwitchPublicData, permGovernanceWrite},
		{http.MethodGet, "/v1/opendata/networks", s.handleNetworkNames, ai.PermEventsRead},
		{http.MethodGet, "/v1/ebpf/l7-capture-policy", s.handleL7CapturePolicyGet, permGovernanceRead},
		{http.MethodPut, "/v1/ebpf/l7-capture-policy", s.handleL7CapturePolicyPut, permGovernanceWrite},
	}
}

// sloRoutes serves SLO statuses, the OpenSLO export and (FX-48, F42) a
// tenant's own definitions. Writes need alert.write: a definition raises
// burn-rate alerts.
func (s *Server) sloRoutes() []apiRoute {
	return []apiRoute{
		{http.MethodGet, "/v1/slos", s.handleSLOs, ai.PermMetricsRead},
		{http.MethodGet, "/v1/slos/openslo", s.handleSLOExport, ai.PermMetricsRead},
		{http.MethodGet, "/v1/slos/definitions", s.handleListSLODefinitions, ai.PermMetricsRead},
		{http.MethodPost, "/v1/slos/definitions", s.handleCreateSLODefinition, permAlertWrite},
		{http.MethodGet, "/v1/slos/definitions/{name}", s.handleGetSLODefinition, ai.PermMetricsRead},
		{http.MethodPut, "/v1/slos/definitions/{name}", s.handleUpdateSLODefinition, permAlertWrite},
		{http.MethodDelete, "/v1/slos/definitions/{name}", s.handleDeleteSLODefinition, permAlertWrite},
	}
}

// dashboardRoutes are the saved report views and the custom dashboards
// users build from panels (blind test G4).
func (s *Server) dashboardRoutes() []apiRoute {
	return []apiRoute{
		{http.MethodGet, "/v1/dashboards", s.handleListDashboards, permMetricsRead},
		{http.MethodPost, "/v1/dashboards", s.handleCreateDashboard, permMetricsWrite},
		{http.MethodGet, "/v1/dashboards/{id}", s.handleGetDashboard, permMetricsRead},
		{http.MethodGet, "/v1/dashboards/{id}/manifest", s.handleExportDashboardManifest, permMetricsRead},
		{http.MethodPost, "/v1/dashboard-manifests/import", s.handleImportDashboardManifest, permMetricsWrite},
		{http.MethodDelete, "/v1/dashboards/{id}", s.handleDeleteDashboard, permMetricsWrite},
		{http.MethodDelete, "/v1/dashboard-report-schedules/{id}", s.handleDeleteReportSchedule, permMetricsWrite},
		{http.MethodDelete, "/v1/dashboard-report-artifacts/{id}", s.handleDeleteReportArtifact, permMetricsWrite},
		{http.MethodGet, "/v1/custom-dashboards", s.handleListCustomDashboards, permMetricsRead},
		{http.MethodPost, "/v1/custom-dashboards", s.handleCreateCustomDashboard, permMetricsWrite},
		{http.MethodGet, "/v1/custom-dashboards/{id}", s.handleGetCustomDashboard, permMetricsRead},
		{http.MethodPut, "/v1/custom-dashboards/{id}", s.handleUpdateCustomDashboard, permMetricsWrite},
		{http.MethodDelete, "/v1/custom-dashboards/{id}", s.handleDeleteCustomDashboard, permMetricsWrite},
		{http.MethodPost, "/v1/custom-dashboards/{id}/screens", s.handleCreateScreen, permSecurityKeys},
	}
}

func (s *Server) deviceRoutes() []apiRoute {
	return []apiRoute{
		{http.MethodGet, "/v1/devices", s.handleListDevices, ai.PermMetricsRead},
		{http.MethodGet, "/v1/device/metrics", s.handleDeviceMetrics, ai.PermMetricsRead},
		{http.MethodGet, "/v1/device/interface-outlook", s.handleInterfaceOutlook, ai.PermMetricsRead},
		{http.MethodGet, "/v1/device/physical-inventory", s.handleDevicePhysicalInventory, ai.PermMetricsRead},
		{http.MethodGet, "/v1/device/neighbors", s.handleDeviceNeighbors, ai.PermTopologyRead},
		{http.MethodGet, "/v1/device/collection-outcomes", s.handleDeviceCollectionOutcomes, ai.PermTopologyRead},
		{http.MethodGet, "/v1/device/identity-conflicts", s.handleIdentityConflicts, ai.PermTopologyRead},
		{http.MethodGet, "/v1/device/traps", s.handleDeviceTraps, ai.PermMetricsRead},
		{http.MethodGet, "/v1/device/syslog", s.handleListDeviceSyslog, ai.PermMetricsRead},
		{http.MethodGet, "/v1/device/syslog/patterns", s.handleListDeviceSyslogPatterns, ai.PermMetricsRead},
		{http.MethodPost, "/v1/device/syslog", s.handleIngestDeviceSyslog, permMetricsWrite},
		{http.MethodGet, "/v1/device/configs", s.handleListDeviceConfigs, ai.PermMetricsRead},
		{http.MethodPost, "/v1/device/configs", s.handleArchiveDeviceConfig, permMetricsWrite},
		{http.MethodGet, "/v1/device/config-policy", s.handleGetDeviceConfigPolicy, ai.PermMetricsRead},
		{http.MethodPut, "/v1/device/config-policy", s.handlePutDeviceConfigPolicy, permMetricsWrite},
		{http.MethodGet, "/v1/device/configs/{id}/policy-evaluation", s.handleGetDeviceConfigPolicyEvaluation, ai.PermMetricsRead},
		{http.MethodGet, "/v1/device-discovery/collectors", s.handleListDeviceCollectors, permAgentRead},
		{http.MethodGet, "/v1/device-discovery/jobs", s.handleListDiscoveryJobs, permAgentRead},
		{http.MethodPost, "/v1/device-discovery/jobs", s.handleCreateDiscoveryJob, permAgentWrite},
		{http.MethodGet, "/v1/device-discovery/jobs/{id}", s.handleGetDiscoveryJob, permAgentRead},
		{http.MethodPost, "/v1/device-discovery/jobs/{id}/run", s.handleRunDiscoveryJob, permAgentWrite},
		{http.MethodPost, "/v1/device-discovery/jobs/{id}/review", s.handleReviewDiscoveryJob, permAgentWrite},
		{http.MethodGet, "/v1/device-discovery/devices", s.handleListMonitoredDevices, permAgentRead},
		{http.MethodPost, "/v1/device-discovery/jobs/{id}/stream", s.handleStreamDevice, permAgentWrite},
		{http.MethodPost, "/v1/device-discovery/devices/stream", s.handleStreamOwnDevice, permAgentWrite},
		{http.MethodDelete, "/v1/device-discovery/jobs/{id}", s.handleDeleteDiscoveryJob, permAgentWrite},
		{http.MethodPost, "/v1/device-discovery/work", s.handleDiscoveryWork, permDeviceDiscoveryCollect},
		{http.MethodPost, "/v1/device-discovery/jobs/{id}/results", s.handleDiscoveryResults, permDeviceDiscoveryCollect},
	}
}

func (s *Server) alertRoutes() []apiRoute {
	return []apiRoute{
		{http.MethodGet, "/v1/alerts", s.handleListAlerts, permAlertRead},
		{http.MethodPost, "/v1/alerts", s.handleCreateAlert, permAlertWrite},
		{http.MethodPost, "/v1/alerts/test-channel", s.handleAlertChannelTest, permAlertWrite},
		{http.MethodGet, "/v1/alerts/active", s.handleListActiveAlerts, permAlertRead},
		{http.MethodGet, "/v1/alerts/active/{fingerprint}/workflow", s.handleAlertWorkflow, permAlertRead},
		{http.MethodPost, "/v1/alerts/active/silence", s.handleSilenceAlert, permAlertWrite},
		{http.MethodPost, "/v1/alerts/active/ack", s.handleAckAlert, permAlertWrite},
		{http.MethodGet, "/v1/alerts/maintenance", s.handleListMaintenanceWindows, permAlertRead},
		{http.MethodPost, "/v1/alerts/maintenance", s.handleUpsertMaintenanceWindow, permAlertWrite},
		{http.MethodPost, "/v1/alerts/maintenance/preview", s.handlePreviewMaintenanceWindows, permAlertRead},
		{http.MethodDelete, "/v1/alerts/maintenance/{id}", s.handleDeleteMaintenanceWindow, permAlertWrite},
		{http.MethodGet, "/v1/alerts/{id}/evaluations", s.handleListAlertEvaluations, permAlertRead},
		{http.MethodGet, "/v1/notification-channels", s.handleListNotificationChannels, permAlertRead},
		{http.MethodPost, "/v1/notification-channels", s.handleCreateNotificationChannel, permAlertWrite},
		{http.MethodPut, "/v1/notification-channels/{id}", s.handleUpdateNotificationChannel, permAlertWrite},
		{http.MethodDelete, "/v1/notification-channels/{id}", s.handleDeleteNotificationChannel, permAlertWrite},
		{http.MethodPost, "/v1/notification-channels/{id}/test", s.handleTestNotificationChannel, permAlertWrite},
		{http.MethodGet, "/v1/alerts/rules/{id}/tag-filter", s.handleGetAlertTagFilter, permAlertRead},
		{http.MethodPut, "/v1/alerts/rules/{id}/tag-filter", s.handlePutAlertTagFilter, permAlertWrite},
		{http.MethodDelete, "/v1/alerts/rules/{id}/tag-filter", s.handleDeleteAlertTagFilter, permAlertWrite},
		{http.MethodGet, "/v1/alerts/rules/{id}/query-group", s.handleGetAlertQueryGroup, permAlertRead},
		{http.MethodGet, "/v1/alerts/rules/{id}/field-receipt", s.handleGetAlertFieldReceipt, permAlertRead},
		{http.MethodGet, "/v1/alerts/rules/{id}/ddos-receipt", s.handleGetAlertDDoSReceipt, permAlertRead},
		{http.MethodGet, "/v1/alerts/rules/{id}/query-source", s.handleGetAlertQuerySource, permAlertRead},
		{http.MethodPut, "/v1/alerts/rules/{id}/query-source", s.handlePutAlertQuerySource, permAlertWrite},
		{http.MethodDelete, "/v1/alerts/rules/{id}/query-source", s.handleDeleteAlertQuerySource, permAlertWrite},
		{http.MethodGet, "/v1/alerts/rules/{id}/path-health-source", s.handleGetAlertPathHealthSource, permAlertRead},
		{http.MethodPut, "/v1/alerts/rules/{id}/path-health-source", s.handlePutAlertPathHealthSource, permAlertWrite},
		{http.MethodDelete, "/v1/alerts/rules/{id}/path-health-source", s.handleDeleteAlertPathHealthSource, permAlertWrite},
		{http.MethodGet, "/v1/alerts/rules/{id}/seasonal-source", s.handleGetAlertSeasonalSource, permAlertRead},
		{http.MethodPut, "/v1/alerts/rules/{id}/seasonal-source", s.handlePutAlertSeasonalSource, permAlertWrite},
		{http.MethodDelete, "/v1/alerts/rules/{id}/seasonal-source", s.handleDeleteAlertSeasonalSource, permAlertWrite},
		{http.MethodGet, "/v1/alerts/rules/{id}/dependency-policy", s.handleGetAlertDependencyPolicy, permAlertRead},
		{http.MethodPut, "/v1/alerts/rules/{id}/dependency-policy", s.handlePutAlertDependencyPolicy, permAlertWrite},
		{http.MethodDelete, "/v1/alerts/rules/{id}/dependency-policy", s.handleDeleteAlertDependencyPolicy, permAlertWrite},
		{http.MethodGet, "/v1/alerts/{id}", s.handleGetAlert, permAlertRead},
		{http.MethodPut, "/v1/alerts/{id}", s.handleUpdateAlert, permAlertWrite},
		{http.MethodDelete, "/v1/alerts/{id}", s.handleDeleteAlert, permAlertWrite},
	}
}

func (s *Server) remediationRoutes() []apiRoute {
	return []apiRoute{
		{http.MethodGet, "/v1/remediation/proposals", s.handleRemediationList, permRemediationPropose},
		{http.MethodPost, "/v1/remediation/proposals", s.handleRemediationPropose, permRemediationPropose},
		{http.MethodGet, "/v1/remediation/rtbh-templates", s.handleRTBHUpstreamTemplates, permRemediationPropose},
		{http.MethodPost, "/v1/remediation/rtbh-preview", s.handleRTBHPreview, permRemediationPropose},
		{http.MethodPost, "/v1/remediation/rtbh-proposals", s.handleProposeRTBHReview, permRemediationPropose},
		{http.MethodPost, "/v1/remediation/flowspec-preview", s.handleFlowSpecPreview, permRemediationPropose},
		{http.MethodPost, "/v1/remediation/flowspec-proposals", s.handleProposeFlowSpecReview, permRemediationPropose},
		{http.MethodGet, "/v1/remediation/proposals/{id}", s.handleRemediationGet, permRemediationPropose},
		{http.MethodGet, "/v1/remediation/proposals/{id}/routing-review", s.handleGetRTBHReview, permRemediationPropose},
		{http.MethodGet, "/v1/remediation/proposals/{id}/flowspec-review", s.handleGetFlowSpecReview, permRemediationPropose},
		{http.MethodPost, "/v1/remediation/proposals/{id}/flowspec-qualification", s.handleQualifyFlowSpec, permRemediationPropose},
		{http.MethodPost, "/v1/remediation/proposals/{id}/flowspec-approve", s.handleApproveFlowSpecReview, permRemediationApprove},
		{http.MethodGet, "/v1/remediation/proposals/{id}/flowspec-handoff", s.handleGetFlowSpecHandoff, permRemediationPropose},
		{http.MethodPost, "/v1/remediation/proposals/{id}/flowspec-withdraw", s.handleWithdrawFlowSpecHandoff, permRemediationApprove},
		{http.MethodPost, "/v1/remediation/diversion-preview", s.handlePreviewDiversion, permRemediationPropose},
		{http.MethodPost, "/v1/remediation/routing-transfer-dry-run", s.handleRoutingTransferDryRun, permRemediationPropose},
		{http.MethodPost, "/v1/remediation/routing-transfer-reviews", s.handleProposeRoutingTransfer, permRemediationPropose},
		{http.MethodGet, "/v1/remediation/routing-transfer-reviews/{id}", s.handleGetRoutingTransferReview, permRemediationPropose},
		{http.MethodPost, "/v1/remediation/routing-transfer-reviews/{id}/approve", s.handleApproveRoutingTransfer, permRemediationApprove},
		{http.MethodGet, "/v1/remediation/routing-transfer-reviews/{id}/rollback", s.handleGetRoutingTransferRollback, permRemediationPropose},
		{http.MethodPost, "/v1/remediation/routing-transfer-reviews/{id}/withdraw", s.handleRequestRoutingTransferWithdrawal, permRemediationApprove},
		{http.MethodPost, "/v1/remediation/diversion-proposals", s.handleProposeDiversion, permRemediationPropose},
		{http.MethodGet, "/v1/remediation/proposals/{id}/diversion-review", s.handleGetDiversionReview, permRemediationPropose},
		{http.MethodPost, "/v1/remediation/proposals/{id}/diversion-approve", s.handleApproveDiversion, permRemediationApprove},
		{http.MethodPost, "/v1/remediation/proposals/{id}/approve", s.handleRemediationApprove, permRemediationApprove},
		{http.MethodPost, "/v1/remediation/proposals/{id}/reject", s.handleRemediationReject, permRemediationApprove},
	}
}

func (s *Server) flowRoutes() []apiRoute {
	return []apiRoute{
		{http.MethodGet, "/v1/flows/ingest-quality", s.handleFlowIngestQuality, permFlowRead},
		{http.MethodGet, "/v1/flows/top", s.handleFlowTop, permFlowRead},
		{http.MethodGet, "/v1/flow-senders", s.handleListFlowSenders, permFlowRead},
		{http.MethodPut, "/v1/flow-senders/{address}", s.handleSaveFlowSender, permAgentWrite},
		{http.MethodDelete, "/v1/flow-senders/{address}", s.handleDeleteFlowSender, permAgentWrite},
		{http.MethodPost, "/v1/flow-senders/work", s.handleFlowSendersWork, permFlowSendersCollect},
		{http.MethodGet, "/v1/flows/capacity", s.handleFlowCapacity, permFlowRead},
		{http.MethodPost, "/v1/flows/capacity/forecast", s.handleCapacityForecast, permFlowRead},
		{http.MethodGet, "/v1/flows/capacity/agreements", s.handleCapacityAgreementList, permFlowAgreementsRead},
		{http.MethodPost, "/v1/flows/capacity/agreements", s.handleCapacityAgreementSave, permFlowAgreementsWrite},
		{http.MethodGet, "/v1/flows/capacity/agreements/{id}", s.handleCapacityAgreementGet, permFlowAgreementsRead},
		{http.MethodPut, "/v1/flows/capacity/agreements/{id}", s.handleCapacityAgreementSave, permFlowAgreementsWrite},
		{http.MethodDelete, "/v1/flows/capacity/agreements/{id}", s.handleCapacityAgreementDelete, permFlowAgreementsWrite},
		{http.MethodGet, "/v1/flows/capacity/agreements/{id}/revisions", s.handleCapacityAgreementList, permFlowAgreementsRead},
		{http.MethodPost, "/v1/flows/capacity/agreements/{id}/check", s.handleCapacityAgreementBill, permFlowAgreementsRead},
		{http.MethodPost, "/v1/flows/capacity/agreements/{id}/sla", s.handleCarrierSLA, permFlowAgreementsRead},
		{http.MethodPost, "/v1/flows/capacity/sla-claims", s.handleCarrierSLAClaim, permFlowAgreementsRead},
		{http.MethodGet, "/v1/flows/peering-candidates", s.handlePeeringCandidates, permFlowRead},
		{http.MethodPost, "/v1/flows/peering-estimate", s.handlePeeringEstimate, permFlowRead},
		{http.MethodPost, "/v1/flows/routing-transfer-estimate", s.handleRoutingTransferEstimate, permFlowAgreementsRead},
		{http.MethodGet, "/v1/flows/anomalies", s.handleFlowAnomalies, permFlowRead},
	}
}

// inTenant runs fn inside the caller's tenant — resolved from the authenticated
// principal (tenant boundary first) — in an RLS-enforced transaction. The auth
// middleware has already injected the principal; a missing one is a 401.
func (s *Server) inTenant(r *http.Request, fn func(context.Context, tenancy.Scope) error) error {
	p := auth.PrincipalFrom(r.Context())
	if p == nil {
		return apierror.Unauthorized("authentication required")
	}
	ctx := tenancy.WithTenant(r.Context(), tenancy.ID(p.TenantID))
	return tenancy.InTenant(ctx, s.pool, fn)
}

// --- tests ---

type testRequest struct {
	Name            string            `json:"name"`
	Type            string            `json:"type"`
	Target          string            `json:"target"`
	IntervalSeconds int               `json:"interval_seconds"`
	TimeoutSeconds  int               `json:"timeout_seconds"`
	Params          map[string]string `json:"params"`
	Enabled         *bool             `json:"enabled"`
}

// toSpec validates the request against the canonical test schema (shared with AI
// authoring, S26).
func (req testRequest) toSpec() (testspec.Spec, error) {
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	return testspec.Clean(testspec.Spec{
		Name:            req.Name,
		Type:            req.Type,
		Target:          req.Target,
		IntervalSeconds: req.IntervalSeconds,
		TimeoutSeconds:  req.TimeoutSeconds,
		Params:          req.Params,
		Enabled:         enabled,
	})
}

// toInput validates a new test and maps it to a store input.
func (req testRequest) toInput() (store.TestInput, error) {
	spec, err := req.toSpec()
	if err != nil {
		return store.TestInput{}, apierror.Validation(err.Error())
	}
	return testInput(spec), nil
}

// toUpdate validates an edit. An edit that leaves a saved target alone goes
// through even when an agent could not use that target: refusing it would keep
// someone from pausing or renaming a test saved before targets were checked.
// keep is then the refusal to give if the saved target turns out to differ.
func (req testRequest) toUpdate() (in store.TestInput, keep, err error) {
	spec, err := req.toSpec()
	if err == nil {
		return testInput(spec), nil, nil
	}
	refused := apierror.Validation(err.Error())
	if _, targetOnly := errors.AsType[*testspec.TargetError](err); targetOnly {
		return testInput(spec), refused, nil
	}
	return store.TestInput{}, nil, refused
}

func testInput(spec testspec.Spec) store.TestInput {
	return store.TestInput{
		Name:            spec.Name,
		Type:            spec.Type,
		Target:          spec.Target,
		IntervalSeconds: spec.IntervalSeconds,
		TimeoutSeconds:  spec.TimeoutSeconds,
		Params:          spec.Params,
		Enabled:         spec.Enabled,
	}
}

func (s *Server) handleListTests(w http.ResponseWriter, r *http.Request) error {
	// SCALE-002: cursor pagination (?after=<id>&limit=<n>) keeps the response
	// bounded instead of loading the entire tests table (mirrors /v1/agents).
	page := testPage{after: r.URL.Query().Get("after"), limit: min(max(intQuery(r, "limit", store.DefaultTestPageSize), 1), store.MaxTestPageSize)}
	wanted, err := tagsWanted(r.URL.Query()["tag"])
	if err != nil {
		return err
	}
	if len(wanted) > 0 { // it looks through many pages, with the tags of every test in them
		release, err := s.beginQuery(w, r)
		if err != nil {
			return err
		}
		defer release()
	}
	if err := s.readTestPage(r, &page, wanted); err != nil {
		return err
	}
	items := s.testListItems(page.tenant, page.tests, page.refusals)
	screen := screenOf(r) != nil
	for i := range items {
		if screen {
			items[i].Test = forScreen(items[i].Test)
			continue
		}
		items[i].Tags = page.tags[items[i].ID]
	}
	resp := map[string]any{"items": items}
	// next_cursor is where the next page begins; absent at the end of the set.
	if page.more {
		resp["next_cursor"] = page.after
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

// testReceipt (DPR-065): registering a test hands back the exact canaries:
// entry — including the server test_id that ties results to this definition.
// Enrolled agents pull the test themselves as part of their tenant's signed
// central test set (G9, docs/adr/central-test-distribution.md); the block is
// the fallback for an agent configured by hand without the test-bundle key
// (the control plane never edits an agent host).
type testReceipt struct {
	*store.Test
	Config testConfigHint `json:"config"`
	// RunCheck says whether agents will run the test; Health summarizes its
	// latest results. Create and update return the run check so a test no
	// agent will run is flagged when it is saved, not discovered later.
	RunCheck *testRunCheck `json:"run_check,omitempty"`
	Health   *testHealth   `json:"health,omitempty"`
	// Tags are there for somebody who may read tags.
	Tags map[string]string `json:"tags,omitzero"`
}

type testConfigHint struct {
	// Canary is one entry of the agent's canaries: list, in the agent's own
	// keys (type, target, interval, timeout, params, test_id). An agent test
	// has none: it reaches its agents only in the signed test set, which
	// carries the addresses they probe.
	Canary map[string]any `json:"canary,omitempty"`
}

func newTestReceipt(t *store.Test) testReceipt {
	check := staticRunCheck(*t)
	if t.Type == testspec.AgentType {
		return testReceipt{Test: t, RunCheck: &check}
	}
	canary := map[string]any{
		"type":     t.Type,
		"interval": fmt.Sprintf("%ds", t.IntervalSeconds),
		"timeout":  fmt.Sprintf("%ds", t.TimeoutSeconds),
		"test_id":  t.ID,
	}
	if t.Target != "" {
		canary["target"] = t.Target
	}
	if len(t.Params) > 0 {
		canary["params"] = t.Params
	}
	return testReceipt{Test: t, Config: testConfigHint{Canary: canary}, RunCheck: &check}
}

func (s *Server) handleCreateTest(w http.ResponseWriter, r *http.Request) error {
	var req testRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	in, err := req.toInput()
	if err != nil {
		return err
	}
	if err := s.guardAllowPrivate(r, in.Params); err != nil {
		return err
	}
	// Per-tenant quota gate (S-T3): creation paths only — telemetry is never
	// quota-dropped. Allow-all unless the ee/billing checker is installed.
	if tid, terr := s.principalTenant(r); terr == nil {
		if qerr := usage.AllowCreate(r.Context(), tid, usage.MeterTests); qerr != nil {
			return apierror.Forbidden(qerr.Error()).WithCode("quota_exceeded")
		}
	}
	var created *store.Test
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		t, e := store.Tests{}.Create(ctx, sc, in)
		if e != nil {
			return e
		}
		created = t
		data := map[string]any{"name": t.Name, "type": t.Type}
		for param := range privilegedTestParams {
			if in.Params[param] == "true" {
				data[param] = true // U-002/U-040: privileged overrides are explicit in the audit trail
			}
		}
		return s.recordAudit(ctx, sc, r, "test.create", t.ID, data)
	}); err != nil {
		return err
	}
	w.Header().Set("Location", "/v1/tests/"+created.ID)
	writeJSON(w, http.StatusCreated, newTestReceipt(created))
	return nil
}

func (s *Server) handleGetTest(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var t *store.Test
	var refusals []store.AgentTestRefusal
	var tenant string
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		x, e := store.Tests{}.Get(ctx, sc, id)
		if e != nil {
			return e
		}
		t, tenant = x, sc.Tenant.String()
		refusals, e = store.Agents{}.TestRefusals(ctx, sc)
		return e
	}); err != nil {
		return err
	}
	receipt := newTestReceipt(t)
	item := s.testListItems(tenant, []store.Test{*t}, refusals)[0]
	receipt.RunCheck, receipt.Health = &item.RunCheck, item.Health
	if p := auth.PrincipalFrom(r.Context()); p != nil && s.permitted(r.Context(), p, permTagsRead) {
		if given, err := s.tagsOfTests(r.Context(), p, []store.Test{*t}); err != nil {
			s.log.Warn("the tags of a test could not be read", "tenant_id", tenant, "test_id", t.ID, "error", err)
		} else {
			receipt.Tags = given[t.ID]
		}
	}
	writeJSON(w, http.StatusOK, receipt)
	return nil
}

// testListItems adds each test's run check and result health. The result view
// is the caller's tenant partition only.
func (s *Server) testListItems(tenant string, tests []store.Test, refusals []store.AgentTestRefusal) []testListItem {
	ids := make(map[string]bool, len(tests))
	for _, t := range tests {
		ids[t.ID] = true
	}
	var healths map[string]*testHealth
	if s.latestResults != nil && tenant != "" {
		recent, _ := s.latestResults.RecentSnapshot(tenant)
		healths = testHealths(s.latestResults.measurements(tenant), recent, ids, time.Now())
	}
	items := make([]testListItem, 0, len(tests))
	for _, t := range tests {
		items = append(items, testListItem{Test: t, RunCheck: runCheck(t, refusals), Health: healths[t.ID]})
	}
	return items
}

func (s *Server) handleUpdateTest(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var req testRequest
	fields, err := decodeEdit(r, &req)
	if err != nil {
		return err
	}
	if err := s.guardAllowPrivate(r, req.Params); err != nil { // what the body asks for, before anything is read
		return err
	}
	var saved *store.Test
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) (err error) {
		saved, err = store.Tests{}.Get(ctx, sc, id)
		return err
	}); err != nil {
		return err
	}
	partial := keepLeftOut(&req, testRequest{Name: saved.Name, Type: saved.Type, Target: saved.Target, IntervalSeconds: saved.IntervalSeconds,
		TimeoutSeconds: saved.TimeoutSeconds, Params: saved.Params, Enabled: &saved.Enabled}, fields)
	in, keep, err := req.toUpdate()
	if err != nil {
		return err
	}
	if err := s.guardAllowPrivate(r, in.Params); err != nil { // and what the edit keeps
		return err
	}
	var t *store.Test
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		now, e := store.Tests{}.Get(ctx, sc, id)
		switch {
		case e != nil:
			return e
		case partial && !now.UpdatedAt.Equal(saved.UpdatedAt):
			return apierror.Conflict("somebody else changed this test a moment ago; look at it and send your edit again")
		case keep != nil && (now.Type != in.Type || now.Target != in.Target):
			return keep
		}
		tagged, e := (store.TestTags{}).Tagged(ctx, sc, id)
		if e != nil {
			return e
		}
		x, e := store.Tests{}.Update(ctx, sc, id, in)
		if e != nil {
			return e
		}
		t = x
		if e := s.keepTestTags(ctx, sc, r, id, tagged); e != nil {
			return e
		}
		data := map[string]any{"name": t.Name}
		for param := range privilegedTestParams {
			if in.Params[param] == "true" {
				data[param] = true // U-002/U-040
			}
		}
		return s.recordAudit(ctx, sc, r, "test.update", id, data)
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, newTestReceipt(t))
	return nil
}

// privilegedTestParams maps deny-by-default test params to the admin-seeded
// permission required to set them. Each is tenant-scoped by construction (the
// test row is RLS-scoped) and recorded explicitly in the audit entry by the
// callers. Certificate verification is not represented here because it cannot
// be disabled, even by a privileged operator.
var privilegedTestParams = map[string]string{
	canary.AllowPrivateParam: permTestAllowPrivate,
}

// guardAllowPrivate enforces the privileged-param permissions (deny by
// default: no principal, missing RBAC, tenant ABAC deny, or a policy-load
// failure is refused).
func (s *Server) guardAllowPrivate(r *http.Request, params map[string]string) error {
	if params["insecure_skip_verify"] == "true" {
		return apierror.Validation("insecure_skip_verify=true is forbidden; certificate verification cannot be disabled; use ca_file for private trust")
	}
	p := auth.PrincipalFrom(r.Context())
	for param, perm := range privilegedTestParams {
		if params[param] != "true" {
			continue
		}
		if p == nil {
			return apierror.Forbidden("setting " + param + " requires permission: " + perm)
		}
		resource := map[string]string{auth.ResourceTenantKey: p.TenantID}
		reason, err := s.decide(r.Context(), p, perm, auth.RBACGlobal, resource)
		if err != nil {
			return err
		}
		switch reason {
		case auth.DecisionAllowed:
		case auth.DecisionPolicyDeny:
			return apierror.Forbidden("setting " + param + " denied by an attribute policy: " + perm)
		default:
			return apierror.Forbidden("setting " + param + " requires permission: " + perm)
		}
	}
	return nil
}

func (s *Server) handleDeleteTest(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if e := (store.Tests{}).Delete(ctx, sc, id); e != nil {
			return e
		}
		return s.recordAudit(ctx, sc, r, "test.delete", id, nil)
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// --- agents (registered via mTLS; the API manages their labels + lifecycle) ---

const maxAgentIDs = 100

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) error {
	// SCALE-010: cursor pagination (?after=<id>&limit=<n>) keeps a fleet-scale
	// response bounded instead of loading every agent row.
	after := r.URL.Query().Get("after")
	limit := intQuery(r, "limit", store.DefaultAgentPageSize)
	// ?id=<id>, up to maxAgentIDs times, asks for exactly these. One that has not
	// joined yet is left out, so waiting for an agent is not an error.
	ids := r.URL.Query()["id"]
	if len(ids) > maxAgentIDs {
		return apierror.Validation(fmt.Sprintf("at most %d agents can be asked for by id", maxAgentIDs))
	}
	var agents []store.Agent
	var testSet *uint64
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var a []store.Agent
		var e error
		if len(ids) > 0 {
			a, e = (store.Agents{}).ListByID(ctx, sc, ids)
		} else {
			a, e = (store.Agents{}).ListPage(ctx, sc, after, limit)
		}
		if e != nil {
			return e
		}
		agents = a
		testSet, e = s.currentTestSetVersion(ctx, sc)
		return e
	}); err != nil {
		return err
	}

	// Rollout evidence is operational context, not a prerequisite for reading
	// the registry. Query it in its own RLS transaction so a temporarily
	// unavailable/corrupt rollout store cannot hide the fleet; the response
	// explicitly reports the degraded state instead of guessing.
	rolloutsAvailable := true
	var rollouts []store.RolloutRecord
	// DPR-176: the identity window comes from the SAME RLS transaction as the
	// rollout evidence, so the fleet view never reads one tenant's credential
	// lifetimes while rendering another's agents. An unreadable identity store
	// leaves every row "unknown" rather than silently "current".
	identities := map[string]store.AgentIdentityWindow{}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		agentIDs := make([]string, len(agents))
		for i := range agents {
			agentIDs[i] = agents[i].ID
		}
		var err error
		rollouts, err = (store.Rollouts{}).ListForAgents(ctx, sc, agentIDs)
		if err != nil {
			return err
		}
		identities, err = (store.AgentIdentities{}).LiveForAgents(ctx, sc, agentIDs)
		return err
	}); err != nil {
		rolloutsAvailable = false
		rollouts = nil
		identities = map[string]store.AgentIdentityWindow{}
		tenantID, _ := s.principalTenant(r)
		s.log.Warn("fleet rollout evidence unavailable", "tenant_id", tenantID, "error", err)
	}
	views, err := buildFleetAgentViews(agents, rollouts, identities, s.fleetRelease(), time.Now())
	if err != nil {
		rolloutsAvailable = false
		tenantID, _ := s.principalTenant(r)
		s.log.Warn("fleet rollout evidence invalid", "tenant_id", tenantID, "error", err)
		views, _ = buildFleetAgentViews(agents, nil, identities, s.fleetRelease(), time.Now())
	}
	applyFleetTestSet(views, testSet)
	if screenOf(r) != nil {
		for i := range views {
			views[i] = agentForScreen(views[i])
		}
	}
	resp := map[string]any{
		"items":           views,
		"control_version": version.Get().Version,
		// DPR-152: the fleet view's own verdict — an agent is stale, or skewed,
		// or simply absent — is read off heartbeats that arrive on the agent
		// gRPC lane. With that lane disabled no agent can report at all, so an
		// empty or uniformly stale fleet is a deployment that is not listening
		// rather than a fleet that has stopped. The reader is told which.
		"agent_transport_running": s.cfg != nil && s.cfg.AgentTransportEnabled(),
		"rollouts_available":      rolloutsAvailable,
	}
	if s.cfg != nil && s.cfg.AgentPort() != 0 {
		resp["agent_port"] = s.cfg.AgentPort()
	}
	// next_cursor is the last id; absent when the page wasn't full (end of set).
	if len(ids) == 0 && len(agents) == limit && limit > 0 {
		resp["next_cursor"] = agents[len(agents)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

func (s *Server) handleGetAgent(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var a *store.Agent
	var rollouts []store.RolloutRecord
	var testSet *uint64
	identities := map[string]store.AgentIdentityWindow{}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		x, e := store.Agents{}.Get(ctx, sc, id)
		if e != nil {
			return e
		}
		a = x
		if testSet, e = s.currentTestSetVersion(ctx, sc); e != nil {
			return e
		}
		// DPR-176: the detail view used to return the bare registry row, so an
		// operator who clicked into an agent — or ran `probectl agent get` —
		// saw LESS than the list they came from: no heartbeat verdict, no
		// version policy, no identity lifetime. The derived health is the same
		// health, read in the same tenant transaction.
		rollouts, e = (store.Rollouts{}).ListForAgents(ctx, sc, []string{x.ID})
		if e != nil {
			return e
		}
		identities, e = (store.AgentIdentities{}).LiveForAgents(ctx, sc, []string{x.ID})
		return e
	}); err != nil {
		return err
	}
	views, err := buildFleetAgentViews([]store.Agent{*a}, rollouts, identities, s.fleetRelease(), time.Now())
	if err != nil || len(views) == 0 {
		// Rollout evidence that cannot be decoded must not hide the agent: fall
		// back to the health that does not depend on it, exactly as the list does.
		views, _ = buildFleetAgentViews([]store.Agent{*a}, nil, identities, s.fleetRelease(), time.Now())
	}
	applyFleetTestSet(views, testSet)
	writeJSON(w, http.StatusOK, views[0])
	return nil
}

// currentTestSetVersion reads the caller's tenant's central test-set version
// inside its RLS transaction (G9); nil when central distribution is off.
func (s *Server) currentTestSetVersion(ctx context.Context, sc tenancy.Scope) (*uint64, error) {
	if s.testSync == nil {
		return nil, nil
	}
	v, err := (store.TestSets{}).Version(ctx, sc)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

type agentPatch struct {
	Name string `json:"name"`
}

func (s *Server) handlePatchAgent(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var req agentPatch
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 200 {
		return apierror.Validation("name is required (1–200 characters)")
	}
	var a *store.Agent
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		x, e := store.Agents{}.Rename(ctx, sc, id, name)
		if e != nil {
			return e
		}
		a = x
		return s.recordAudit(ctx, sc, r, "agent.update", id, map[string]any{"name": name})
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, a)
	return nil
}

func (s *Server) handleDeleteAgent(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if e := (store.Agents{}).Delete(ctx, sc, id); e != nil {
			return e
		}
		return s.recordAudit(ctx, sc, r, "agent.delete", id, nil)
	}); err != nil {
		return err
	}
	if tenant, err := s.principalTenant(r); err == nil && s.routerWatch != nil {
		if err := s.routerWatch.ForgetUnheard(r.Context(), tenancy.ID(tenant)); err != nil { // the watch tries again
			s.log.Warn("the routers beside a deleted agent are still listed", "tenant_id", tenant, "agent_id", id, "error", err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

const maxJSONBody = 1 << 20

// decodeJSON decodes one size-limited JSON request body. Oversized bodies map
// to 413; malformed, unknown-field, or trailing JSON maps to 400, with the field or the place that is wrong.
func decodeJSON(r *http.Request, dst any) error {
	return decodeJSONLimit(r, maxJSONBody, dst)
}

func decodeJSONLimit(r *http.Request, maxBytes int64, dst any) error {
	// AUTHZ-05: refuse the preflight-free, form-settable content-types so a
	// cookie-authenticated JSON mutation cannot be driven cross-origin.
	if httpbody.FormSafeContentType(r) {
		return apierror.UnsupportedMediaType("request body Content-Type must be application/json")
	}
	if err := httpbody.DecodeHTTPJSONStrict(nil, r, maxBytes, dst); err != nil {
		if errors.Is(err, httpbody.ErrTooLarge) {
			return apierror.TooLarge("request body exceeds size cap")
		}
		return apierror.BadRequest(cmp.Or(httpbody.Explain(err), "invalid JSON request body"))
	}
	return nil
}
