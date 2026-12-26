// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package tenantlife

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/govern"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowsnapshot"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// SubjectPlaneResult is one plane's subject-lifecycle receipt.
type SubjectPlaneResult struct {
	Plane     string `json:"plane"`
	Status    string `json:"status,omitempty"`
	Rows      int64  `json:"rows,omitempty"`
	Deleted   int64  `json:"deleted,omitempty"`
	Remaining int64  `json:"remaining,omitempty"`
	Projected bool   `json:"projected,omitempty"`
	Notes     string `json:"notes,omitempty"`
}

const (
	SubjectStatusExported       = "exported"
	SubjectStatusDeleted        = "deleted"
	SubjectStatusCoveredByPlane = "covered_by_parent"
	SubjectStatusRetainedIR     = "retained_encrypted_evidence"
	SubjectStatusProjected      = "projected"
	SubjectStatusFailed         = "failed"
	SubjectStatusNotDeployed    = "not_deployed"
	SubjectStatusNotCapable     = "not_capable"
	_                           = "not_subject_addressable"
)

// SubjectManifest describes a subject portability bundle.
type SubjectManifest struct {
	FormatVersion int                  `json:"format_version"`
	TenantID      string               `json:"tenant_id"`
	SubjectHash   string               `json:"subject_hash"`
	ExportedAt    time.Time            `json:"exported_at"`
	Planes        []SubjectPlaneResult `json:"planes"`
	Notes         []string             `json:"notes"`
	Redacted      bool                 `json:"redacted"`
}

// SubjectErasureReport is the receipt returned by EraseSubject. It is not a
// tenant deletion attestation: immutable audit rows are projected, and backup
// copies age out under the tenant backup policy. Complete is true only when
// every deployed plane was erased or count-verified clean; a deployed
// not-capable plane keeps the receipt incomplete. The report is still hashed
// and audited so the request has a durable proof.
type SubjectErasureReport struct {
	FormatVersion int                  `json:"format_version"`
	TenantID      string               `json:"tenant_id"`
	SubjectHash   string               `json:"subject_hash"`
	Actor         string               `json:"actor"`
	Reason        string               `json:"reason,omitempty"`
	StartedAt     time.Time            `json:"started_at"`
	FinishedAt    time.Time            `json:"finished_at"`
	Planes        []SubjectPlaneResult `json:"planes"`
	Complete      bool                 `json:"complete"`
	ReportSHA256  string               `json:"report_sha256"`
}

type flowSubjectDeleter interface {
	DeleteSubject(ctx context.Context, tenantID, subject string) (deleted, remaining int64, err error)
}

type otelSubjectDeleter interface {
	EraseSubject(ctx context.Context, tenantID, subject string) (deleted, remaining int, err error)
}

type otelSubjectExporter interface {
	ExportSubject(ctx context.Context, tenantID, subject string, spansW, logsW io.Writer) (spans, logs int64, err error)
}

type tsdbSubjectExporter interface {
	ExportSubject(ctx context.Context, tenantID, subject string, w io.Writer) (rows int64, err error)
}

type tsdbSubjectDeleter interface {
	DeleteSubject(ctx context.Context, tenantID, subject string) (deleted, remaining int64, err error)
}

type topologySubjectExporter interface {
	ExportSubject(tenantID, subject string, w io.Writer) (nodes, edges, deviceNodes int64, err error)
}

type topologySubjectDeleter interface {
	DeleteSubject(tenantID, subject string) (deleted, remaining, deviceDeleted, deviceRemaining int64)
}

type ebpfSubjectExporter interface {
	ExportSubject(ctx context.Context, tenantID, subject string, w io.Writer) (rows int64, err error)
}

type ebpfSubjectDeleter interface {
	DeleteSubject(ctx context.Context, tenantID, subject string) (deleted, remaining int64, err error)
}

type endpointSubjectExporter interface {
	ExportSubject(tenantID, subject string, w io.Writer) (rows int64, err error)
}

type endpointSubjectDeleter interface {
	DeleteSubject(tenantID, subject string) (deleted, remaining int64)
}

type subjectTableDisposition uint8

const (
	subjectTableDeleteMatches subjectTableDisposition = iota
	subjectTableProjectMatches
	subjectTableNoSubject
	subjectTableRetainEncryptedEvidence
	subjectTableDerivedFlowCache
	subjectTableReportChunks
	subjectTableDiscardStaging
)

type subjectTablePolicy struct {
	plane                    string
	disposition              subjectTableDisposition
	exact                    []string
	contains                 []string
	derivedReports           bool // erase opaque source-aware copies; export stays owner-scoped
	agentAddressMembers      bool // exact typed members, never an array text substring
	physicalInventoryMembers bool // original component text leaves may carry personal data
	configuredTestReferences bool // structural test UUIDs are not personal text
	// clears is a column that only says which person did something with the row. The row is about something else: it is
	// exported with that person, and stays without them after clearing, a SET list.
	clears, clearing string
}

// clearPolicy matches the rows that clears is about.
func (p subjectTablePolicy) clearPolicy() subjectTablePolicy {
	return subjectTablePolicy{plane: p.plane, disposition: subjectTableDeleteMatches, exact: []string{p.clears}}
}

// subjectPostgresTablePolicies is the fail-closed privacy inventory for the
// live tenant-owned PostgreSQL schema. subjectTenantOwnedTables derives the
// other side of this comparison from pg_catalog before any row is changed. A
// new tenant table therefore cannot silently inherit a "Complete" receipt: its
// migration must make an explicit delete-vs-project decision here.
//
// Every policy deliberately names only columns whose product contract makes
// them data-subject-bearing. Structured owner/actor identifiers compare exact
// normalized aliases. Escaped substring matching is limited to documented
// free-text/JSON evidence columns. Tables with no first-class subject fields
// say so explicitly; they are never searched with a generic row scan.
// audit_events is projected because mutating an old hash-chain row would
// destroy the evidence.
var subjectPostgresTablePolicies = map[string]subjectTablePolicy{

	"abac_policies": {plane: "postgres:abac_policies", disposition: subjectTableNoSubject},
	// Exact synthetic coverage rows may name an agent subject or a target
	// address/URI containing a subject alias. Their bounded storage does not
	// make them exempt from subject export and erasure. The state row contains
	// only a tenant id, timestamps, counts and truncation metadata.
	"coverage_evidence_state": {plane: "postgres:coverage_evidence_state", disposition: subjectTableNoSubject},
	"coverage_evidence_latest": {
		plane: "postgres:coverage_evidence_latest", disposition: subjectTableDeleteMatches,
		exact: []string{"agent_id", "target"}, contains: []string{"target"},
	},
	"coverage_evidence_recent": {
		plane: "postgres:coverage_evidence_recent", disposition: subjectTableDeleteMatches,
		exact: []string{"agent_id", "target"}, contains: []string{"target"},
	},
	"instant_test_runs": {
		plane: "postgres:instant_test_runs", disposition: subjectTableDeleteMatches,
		exact: []string{"requested_by"},
	},
	"instant_test_assignments": {
		plane: "postgres:instant_test_assignments", disposition: subjectTableDeleteMatches,
		exact: []string{"agent_id"}, contains: []string{"result"},
	},
	"a2a_mesh_results": {
		plane: "postgres:a2a_mesh_results", disposition: subjectTableDeleteMatches,
		exact: []string{"agent_id", "peer_agent_id"},
	},
	"agent_enroll_tokens": {
		plane: "postgres:agent_enroll_tokens", disposition: subjectTableDeleteMatches,
		exact: []string{"id", "agent_id", "created_by", "used_by_agent"},
	},
	"agent_identities": {
		plane: "postgres:agent_identities", disposition: subjectTableDeleteMatches,
		exact: []string{"id", "agent_id", "spiffe_id", "revoked_by"},
	},
	"agents": {
		plane: "postgres:agents", disposition: subjectTableDeleteMatches,
		exact:    []string{"id", "name", "hostname", "spiffe_id"},
		contains: []string{"labels"},
	},
	// Sealed copies of answers given in the last ten minutes, for a repeated request.
	"ai_answer_replays": {plane: "postgres:ai_answer_replays", disposition: subjectTableDiscardStaging},
	"ai_answers": {
		plane: "ai_answers", disposition: subjectTableDeleteMatches,
		contains: []string{"question", "root_cause", "payload"},
	},
	"ai_feedback": {
		plane: "postgres:ai_feedback", disposition: subjectTableDeleteMatches,
		exact:    []string{"user_id"},
		contains: []string{"question", "comment"},
	},
	// DPR-214: migrations 0095/0096/0099 added four tenant-owned tables without
	// classifying them here, and subject erasure fails closed on anything it
	// cannot classify — correctly, since the alternative is leaving a subject's
	// rows behind and reporting success. That refusal is what CI's integration
	// job has been failing on.
	"alert_active_state": {
		plane: "postgres:alert_active_state", disposition: subjectTableDeleteMatches,
		// labels carry whatever the rule matched on, and reason is free text an
		// operator writes — the same shape as alert_evaluation_receipts and
		// incident_correlation_overrides respectively.
		contains: []string{"labels", "reason"},
	},
	// Per-tenant evaluator heartbeat: tenant_id, evaluated_at, interval, updated_at.
	// There is no subject-bearing column to match on.
	"alert_evaluator_status": {plane: "postgres:alert_evaluator_status", disposition: subjectTableNoSubject},
	"alert_evaluation_receipts": {
		plane: "postgres:alert_evaluation_receipts", disposition: subjectTableDeleteMatches,
		contains: []string{"labels", "seasonal_flow_scope", "field_change_receipt", "ddos_receipt"},
	},
	"alert_maintenance_windows": {
		plane: "postgres:alert_maintenance_windows", disposition: subjectTableDeleteMatches,
		exact:    []string{"created_by"},
		contains: []string{"match"},
	},
	// RTO-20: per-series notification bookkeeping — tenant_id, fingerprint (the
	// rule+label state key, the same opaque handle alert_ops stores without
	// treating it as a subject), firing_since, last_notified, updated_at. No
	// subject-bearing column to match on (like alert_evaluator_status); the row
	// is deleted when the firing episode resolves and cascades on tenant delete.
	"alert_notifications": {plane: "postgres:alert_notifications", disposition: subjectTableNoSubject},
	"alert_ops": {
		plane: "postgres:alert_ops", disposition: subjectTableDeleteMatches,
		exact: []string{"acked_by"},
	},
	// Metadata and saved-query rules retain a configuring user reference and
	// user-entered selection values. Decode these documents for subject erasure;
	// opaque group keys and structural rule IDs are not subject selectors.
	// The decoded scanner projects known version1 context/view/hierarchy and
	// tag-binding references out of selection; matching exports keep whole rows.
	"alert_rules": {
		plane: "postgres:alert_rules", disposition: subjectTableDeleteMatches,
		contains: []string{"tag_filter", "query_source", "dependency_policy", "path_health_source", "seasonal_source"},
	},
	"audit_events": {plane: "audit", disposition: subjectTableProjectMatches},
	"audit_subject_erasures": {
		plane:       "audit:subject_erasure_projection",
		disposition: subjectTableProjectMatches,
	},
	"change_events": {
		plane: "postgres:change_events", disposition: subjectTableDeleteMatches,
		exact:    []string{"actor", "target"},
		contains: []string{"title", "summary", "attributes", "routing_source"},
	},
	// One row per (policy, rule) already alerted on: both are policy identifiers
	// from the compliance engine, never a subject.
	"compliance_alerted": {plane: "postgres:compliance_alerted", disposition: subjectTableNoSubject},
	// budget_key is the cost signal's Target, and every other table storing a
	// target matches on it exactly (change_events, incident_signals, incidents,
	// incident_correlation_overrides).
	"cost_budget_alerted": {
		plane: "postgres:cost_budget_alerted", disposition: subjectTableDeleteMatches,
		exact: []string{"budget_key"},
	},
	"dashboard_report_artifacts": {
		plane: "postgres:dashboard_report_artifacts", disposition: subjectTableDeleteMatches,
		exact: []string{"generated_by"}, derivedReports: true,
	},
	"dashboard_report_artifact_chunks": {
		plane: "postgres:dashboard_report_artifact_chunks", disposition: subjectTableReportChunks,
	},
	"dashboard_report_schedules": {
		plane: "postgres:dashboard_report_schedules", disposition: subjectTableDeleteMatches,
		exact: []string{"owner_id"},
	},
	"dashboard_views": {
		plane: "postgres:dashboard_views", disposition: subjectTableDeleteMatches,
		exact: []string{"owner_id"}, contains: []string{"definition"},
	},
	"device_collection_outcomes": {
		plane: "postgres:device_collection_outcomes", disposition: subjectTableDeleteMatches,
		exact: []string{"agent_id", "configured_target"},
	},
	"device_neighbor_evidence": {
		plane: "postgres:device_neighbor_evidence", disposition: subjectTableDeleteMatches,
		exact: []string{
			"agent_id", "local_device_address", "local_device_name", "local_port_id",
			"remote_chassis_id", "remote_device_name", "remote_port_id",
			"remote_management_address", "remote_platform",
		},
	},
	// D-60: the control plane's SNMP trap read model (migration 0126). Each row
	// names the tenant's device and its trap sender (addresses, the configured
	// source name or USM user — never a credential) and carries the device's own
	// varbind values, which can name a subject (an interface description, a
	// logged-in user). Subject erasure therefore deletes matching rows like the
	// neighbor evidence above; full-tenant erasure cascades.
	"device_traps": {
		plane: "postgres:device_traps", disposition: subjectTableDeleteMatches,
		exact:    []string{"agent_id", "device_address", "source_address", "auth_principal"},
		contains: []string{"varbinds"},
	},
	// FX-2 routing keys are opaque UUIDs. Operator-owned site/VRF labels
	// live on contexts, entity names on entities, and source aliases on
	// evidence rows. Parent deletion cascades links/evidence.
	// Site/VRF labels are operator-owned infrastructure names, like projects
	// and organizations. Subject erasure must not cascade an entire routing
	// context and all its independent telemetry because one label matched.
	"entity_contexts":           {plane: "postgres:entity_contexts", disposition: subjectTableNoSubject},
	"entity_path_test_contexts": {plane: "postgres:entity_path_test_contexts", disposition: subjectTableNoSubject},
	"entity_path_targets":       {plane: "postgres:entity_path_targets", disposition: subjectTableNoSubject},
	"entity_test_contexts":      {plane: "postgres:entity_test_contexts", disposition: subjectTableNoSubject},
	"entity_agent_contexts": {
		plane: "postgres:entity_agent_contexts", disposition: subjectTableDeleteMatches,
		exact: []string{"agent_id"},
	},
	"entity_source_contexts": {
		plane: "postgres:entity_source_contexts", disposition: subjectTableDeleteMatches,
		exact: []string{"agent_id"}, contains: []string{"source_ref"},
	},
	"entities": {
		plane: "postgres:entities", disposition: subjectTableDeleteMatches,
		exact:    []string{"source_agent_id"},
		contains: []string{"label", "configured_ref"},
	},
	"entity_evidence": {
		plane: "postgres:entity_evidence", disposition: subjectTableDeleteMatches,
		agentAddressMembers: true, physicalInventoryMembers: true, configuredTestReferences: true,
		exact: []string{"agent_id", "origin_serial"},
		contains: []string{"alias_value", "source_ref", "configured_ref", "interface_name", "interface_description",
			"neighbor_local_port_id", "neighbor_remote_port_id", "neighbor_chassis_id",
			"neighbor_device_name", "neighbor_management_address", "snmp_system_name", "snmp_system_description"},
	},
	"entity_links": {plane: "postgres:entity_links", disposition: subjectTableNoSubject},
	// FX-3 tags can carry a subject in a reviewed value, a collected SNMP
	// selector or the CMDB provenance. UUID-only context and revision rows do
	// not. A matching definition deletion cascades its assignments and rules.
	"tenant_tag_revisions": {plane: "postgres:tenant_tag_revisions", disposition: subjectTableNoSubject},
	"tenant_tag_definitions": {
		plane: "postgres:tenant_tag_definitions", disposition: subjectTableDeleteMatches,
		exact: []string{"key"},
	},
	"tenant_tag_assignments": {
		plane: "postgres:tenant_tag_assignments", disposition: subjectTableDeleteMatches,
		exact:    []string{"agent_id", "exporter_agent_id"},
		contains: []string{"value", "source_ref", "exporter_source_ref"},
	},
	"tenant_tag_rules": {
		plane: "postgres:tenant_tag_rules", disposition: subjectTableDeleteMatches,
		contains: []string{"value", "name_pattern", "snmp_value"},
	},
	// Policy patterns can contain explicit subject text. Overrides retain
	// only owned interface/configuration UUIDs and a fixed role vocabulary;
	// the actor remains in the existing audit stream, not a new owner column.
	"interface_role_policies": {
		plane: "postgres:interface_role_policies", disposition: subjectTableDeleteMatches,
		contains: []string{"definition"},
	},
	"interface_role_overrides":          {plane: "postgres:interface_role_overrides", disposition: subjectTableNoSubject},
	"flow_capacity_agreements":          {plane: "postgres:flow_capacity_agreements", disposition: subjectTableNoSubject},
	"flow_capacity_agreement_revisions": {plane: "postgres:flow_capacity_agreement_revisions", disposition: subjectTableDeleteMatches, contains: []string{"definition"}},
	"flow_capacity_agreement_refs":      {plane: "postgres:flow_capacity_agreement_refs", disposition: subjectTableNoSubject},
	"flow_capacity_agreement_sla_refs":  {plane: "postgres:flow_capacity_agreement_sla_refs", disposition: subjectTableNoSubject},
	// Hash-only first receipts prevent erased source witnesses from being
	// refilled. All subject-bearing source selectors live in the cascade payload.
	"device_counter_captures": {plane: "postgres:device_counter_captures", disposition: subjectTableNoSubject},
	"device_counter_capture_sources": {
		plane: "postgres:device_counter_capture_sources", disposition: subjectTableDeleteMatches,
		exact: []string{"agent_id"}, contains: []string{"source_ref"},
	},
	// Routing source identifiers can name an administratively registered
	// subject. Removing a matching generation cascades its complete routes.
	"bgp_routing_views": {
		plane: "postgres:bgp_routing_views", disposition: subjectTableDeleteMatches,
		exact: []string{"collector_agent_id", "source_ref"}, contains: []string{"peer_identity"},
	},
	"bgp_public_snapshots": {
		plane: "postgres:bgp_public_snapshots", disposition: subjectTableDeleteMatches,
		exact: []string{"collector_agent_id", "source_ref"},
	},
	// Prefixes, numeric AS segments, wire attributes and next-hop addresses
	// are operator network inventory, without first-class person ownership.
	"bgp_routing_entries":     {plane: "postgres:bgp_routing_entries", disposition: subjectTableNoSubject},
	"bgp_routers":             {plane: "postgres:bgp_routers", disposition: subjectTableNoSubject},
	"bgp_router_neighbors":    {plane: "postgres:bgp_router_neighbors", disposition: subjectTableNoSubject},
	"bgp_router_routes":       {plane: "postgres:bgp_router_routes", disposition: subjectTableNoSubject},
	"bgp_visibility_monitors": {plane: "postgres:bgp_visibility_monitors", disposition: subjectTableNoSubject},
	"bgp_visibility_points":   {plane: "postgres:bgp_visibility_points", disposition: subjectTableNoSubject},
	"bgp_as_path_history": {
		plane: "postgres:bgp_as_path_history", disposition: subjectTableDeleteMatches,
		exact: []string{"collector_agent_id", "source_ref"},
	},
	"bmp_session_evidence": {
		plane: "postgres:bmp_session_evidence", disposition: subjectTableDeleteMatches,
		exact: []string{"collector_agent_id", "source_ref"},
	},
	// The decoded-document scanner selects source identifiers from this JSON.
	// Structural scope UUIDs and network inventory are not subject ownership. Content
	// deletion cascades payload links; hash-only first receipts remain tombstones
	// and prevent a replay from attaching the erased content again.
	"bgp_flow_capture_objects":         {plane: "postgres:bgp_flow_capture_objects", disposition: subjectTableDeleteMatches, contains: []string{"searchable_body"}},
	"bgp_flow_capture_receipts":        {plane: "postgres:bgp_flow_capture_receipts", disposition: subjectTableNoSubject},
	"bgp_flow_capture_payloads":        {plane: "postgres:bgp_flow_capture_payloads", disposition: subjectTableNoSubject},
	"bgp_flow_capture_intents":         {plane: "postgres:bgp_flow_capture_intents", disposition: subjectTableNoSubject},
	"bgp_flow_capture_intent_payloads": {plane: "postgres:bgp_flow_capture_intent_payloads", disposition: subjectTableNoSubject},
	"resolver_dns_intervals": {
		plane: "postgres:resolver_dns_intervals", disposition: subjectTableDeleteMatches,
		exact: []string{"agent_id"}, contains: []string{"source_ref"},
	},
	// FX-48 (F45): per-day lookup counts of the registered domains a tenant's
	// resolvers answered, and the digests of the resolver minutes already
	// counted; no client address, agent or source reference is kept.
	"resolver_dns_names":        {plane: "postgres:resolver_dns_names", disposition: subjectTableNoSubject},
	"resolver_dns_name_minutes": {plane: "postgres:resolver_dns_name_minutes", disposition: subjectTableNoSubject},
	"entity_fault_receipts": {
		plane: "postgres:entity_fault_receipts", disposition: subjectTableDeleteMatches,
		exact: []string{"agent_id"}, contains: []string{"source_ref"},
	},
	// An NMS import is operator-owned network inventory and review state:
	// source references, device/site/group keys, normalized candidate labels,
	// page receipts and provenance do not identify a first-class person for
	// per-subject erasure. As for device configuration archives, full-tenant
	// erasure removes these tenant-owned tables through the tenant cascade.
	// Explicit entries keep new import tables inside the fail-closed catalog.
	"nms_import_sources":        {plane: "postgres:nms_import_sources", disposition: subjectTableNoSubject},
	"nms_import_plans":          {plane: "postgres:nms_import_plans", disposition: subjectTableNoSubject},
	"nms_import_pages":          {plane: "postgres:nms_import_pages", disposition: subjectTableNoSubject},
	"nms_import_capture_steps":  {plane: "postgres:nms_import_capture_steps", disposition: subjectTableNoSubject},
	"nms_import_rows":           {plane: "postgres:nms_import_rows", disposition: subjectTableNoSubject},
	"nms_import_provenance":     {plane: "postgres:nms_import_provenance", disposition: subjectTableNoSubject},
	"nms_import_groups":         {plane: "postgres:nms_import_groups", disposition: subjectTableNoSubject},
	"nms_import_group_members":  {plane: "postgres:nms_import_group_members", disposition: subjectTableNoSubject},
	"nms_import_poll_proposals": {plane: "postgres:nms_import_poll_proposals", disposition: subjectTableNoSubject},
	"nms_import_alert_bindings": {plane: "postgres:nms_import_alert_bindings", disposition: subjectTableNoSubject},
	// WEB-26: migrations 0104/0105 added three durable tenant-owned device tables
	// that subject erasure was failing closed on because they were unclassified.
	// device_configs is a per-device configuration archive (device target, source,
	// redacted content, version hashes) — tenant infrastructure state, not data
	// about a DSAR data-subject, so it has no first-class subject column. The whole
	// archive is removed on FULL-tenant erasure through the tenants ON DELETE
	// CASCADE; a per-subject erase leaves it untouched.
	"device_configs": {plane: "postgres:device_configs", disposition: subjectTableNoSubject},
	// Configuration rules are device policy and carry no subject identity.
	// Tenant deletion removes each revision through its owned device.
	"device_config_policy_revisions": {plane: "postgres:device_config_policy_revisions", disposition: subjectTableNoSubject},
	// device_syslog is the tenant's own device syslog archive (device/source
	// address/hostname identify the tenant's infrastructure; message/raw/labels are
	// free-text log bodies). Like device_configs it is tenant operational state
	// rather than DSAR per-subject data, removed on full-tenant erase via CASCADE.
	"device_syslog": {plane: "postgres:device_syslog", disposition: subjectTableNoSubject},
	// Replay claims contain a configured source name and random nonce, not a
	// subject identity or the untrusted syslog message body.
	"device_syslog_replay": {plane: "postgres:device_syslog_replay", disposition: subjectTableNoSubject},
	// Fault queue rows retain typed device observations and expire with the raw row.
	"device_syslog_fault_queue": {plane: "postgres:device_syslog_fault_queue", disposition: subjectTableNoSubject},
	"kubernetes_inventory_sources": {
		plane: "postgres:kubernetes_inventory_sources", disposition: subjectTableDeleteMatches,
		exact: []string{"agent_id", "namespace"},
	},
	"kubernetes_inventory_objects": {
		plane: "postgres:kubernetes_inventory_objects", disposition: subjectTableDeleteMatches,
		exact: []string{"object_uid"}, contains: []string{"object_name"},
	},
	"kubernetes_inventory_addresses": {
		plane: "postgres:kubernetes_inventory_addresses", disposition: subjectTableDeleteMatches,
		exact: []string{"object_uid", "address_text"},
	},
	"kubernetes_inventory_relationships": {
		plane: "postgres:kubernetes_inventory_relationships", disposition: subjectTableDeleteMatches,
		exact: []string{"witness_uid", "from_uid", "to_uid"},
	},
	"kubernetes_inventory_staging":     {plane: "postgres:kubernetes_inventory_staging", disposition: subjectTableDiscardStaging},
	"kubernetes_inventory_stage_parts": {plane: "postgres:kubernetes_inventory_stage_parts", disposition: subjectTableDiscardStaging},
	"kubernetes_inventory_generations": {plane: "postgres:kubernetes_inventory_generations", disposition: subjectTableNoSubject},
	"kubernetes_inventory_windows":     {plane: "postgres:kubernetes_inventory_windows", disposition: subjectTableNoSubject},
	// Saved expressions can contain addresses or operator-entered identities.
	// Known saved-filter/tag UUID references are structural; the decoded
	// selector preserves criteria, personal keys and unknown/invalid values.
	// Remove matching configuration on subject erasure; full erasure discovers
	// the tenant-owned table and exports/deletes it through the ordinary path.
	"flow_query_filters": {
		plane: "postgres:flow_query_filters", disposition: subjectTableDeleteMatches,
		exact: []string{"updated_by"}, contains: []string{"name", "description", "expression"},
	},
	"flow_query_views": {
		plane: "postgres:flow_query_views", disposition: subjectTableDeleteMatches,
		exact: []string{"owner_id"}, contains: []string{"name", "definition"},
	},
	"flow_query_view_preferences": {
		plane: "postgres:flow_query_view_preferences", disposition: subjectTableDeleteMatches,
		exact: []string{"owner_id"},
	},
	// These contain encrypted result/cursor keys, not portable source data.
	// Subject erasure invalidates and physically purges the entire tenant cache
	// under its own durable lease, after validating the destructive selector.
	"flow_snapshots":       {plane: "flow_query_cache", disposition: subjectTableDerivedFlowCache},
	"flow_snapshot_epochs": {plane: "flow_query_cache", disposition: subjectTableDerivedFlowCache},
	// A channel can be a person's mailbox or pager.
	"notification_channels": {
		plane: "postgres:notification_channels", disposition: subjectTableDeleteMatches,
		contains: []string{"name", "spec"},
		clears:   "summary_by", clearing: "summary='none', summary_by='', summary_next_at=NULL",
	},
	"incident_messages": {plane: "postgres:incident_messages", disposition: subjectTableNoSubject},
	"otlp_exports":      {plane: "postgres:otlp_exports", disposition: subjectTableNoSubject},
	"cost_links":        {plane: "postgres:cost_links", disposition: subjectTableNoSubject},
	// Routers and the sites they stand at. They name no person.
	"flow_senders": {plane: "postgres:flow_senders", disposition: subjectTableNoSubject},
	"flow_ingest_quality_receipts": {
		plane: "postgres:flow_ingest_quality_receipts", disposition: subjectTableDeleteMatches,
		exact: []string{"agent_id", "exporter_address"},
	},
	"incident_correlation_overrides": {
		plane: "postgres:incident_correlation_overrides", disposition: subjectTableDeleteMatches,
		exact:    []string{"created_by", "reversed_by", "target", "prefix"},
		contains: []string{"reason", "reversal_reason"},
	},
	"incident_integrations": {plane: "postgres:incident_integrations", disposition: subjectTableNoSubject},
	"incident_journal_entries": {
		plane: "incident_journal", disposition: subjectTableDeleteMatches,
		exact:    []string{"created_by"},
		contains: []string{"body"},
	},
	"custom_dashboards": {
		plane: "postgres:custom_dashboards", disposition: subjectTableDeleteMatches,
		exact: []string{"owner_id"}, contains: []string{"name"},
	},
	// A cluster's own Pod names, image digests and public keys, and which Pod an
	// agent runs in. Both are replaced in place and name no person.
	"kubernetes_rollout_reports": {plane: "postgres:kubernetes_rollout_reports", disposition: subjectTableNoSubject},
	"kubernetes_pod_proofs":      {plane: "postgres:kubernetes_pod_proofs", disposition: subjectTableNoSubject},
	"detection_mutes": {
		plane: "postgres:detection_mutes", disposition: subjectTableDeleteMatches,
		exact:    []string{"created_by", "target"},
		contains: []string{"reason"},
	},
	"tenant_egress_allowlist": {
		plane: "postgres:tenant_egress_allowlist", disposition: subjectTableDeleteMatches,
		exact:    []string{"created_by"},
		contains: []string{"note"},
	},
	"incident_share_artifacts": {
		plane: "postgres:incident_share_artifacts", disposition: subjectTableDeleteMatches,
		exact:    []string{"created_by"},
		contains: []string{"payload"},
	},
	"incident_signals": {
		plane: "postgres:incident_signals", disposition: subjectTableDeleteMatches,
		exact:    []string{"target"},
		contains: []string{"title", "summary", "attributes"},
	},
	"ir_attribution_records": {
		plane:       "audit:ir_attribution_encrypted",
		disposition: subjectTableRetainEncryptedEvidence,
	},
	"incidents": {
		plane: "postgres:incidents", disposition: subjectTableDeleteMatches,
		exact:    []string{"target", "prefix"},
		contains: []string{"title"},
		clears:   "taken_by", clearing: "taken_by='', taken_at=NULL",
	},
	// WEB-26 (migration 0105): a saved inventory view is operator UI state, but
	// owner_id ties it to one operator identity — the same shape as
	// dashboard_views.owner_id — so an owning operator's DSAR erase deletes their
	// saved views. filters is the operator's own filter choices, not subject data.
	"inventory_saved_views": {
		plane: "postgres:inventory_saved_views", disposition: subjectTableDeleteMatches,
		exact: []string{"owner_id"},
	},
	"mcp_tokens": {
		plane: "postgres:mcp_tokens", disposition: subjectTableDeleteMatches,
		exact: []string{"id", "user_id"},
	},
	"organizations": {plane: "postgres:organizations", disposition: subjectTableNoSubject},
	"otlp_tokens":   {plane: "postgres:otlp_tokens", disposition: subjectTableNoSubject},
	"projects":      {plane: "postgres:projects", disposition: subjectTableNoSubject},
	"prospect_engagements": {
		plane: "postgres:prospect_engagements", disposition: subjectTableDeleteMatches,
		exact: []string{"owner_id"}, contains: []string{"preparer"},
	},
	// Pending PSA claims contain business IDs, counts and a system audit sequence.
	"psa_autotask_adjustment_pending": {plane: "postgres:psa_autotask_adjustment_pending", disposition: subjectTableNoSubject},
	"psa_halo_sync_pending":           {plane: "postgres:psa_halo_sync_pending", disposition: subjectTableNoSubject},
	"remediation_proposals": {
		plane: "postgres:remediation_proposals", disposition: subjectTableDeleteMatches,
		exact:    []string{"proposed_by", "decided_by", "target", "proposed_user_id"},
		contains: []string{"rationale", "decision_note", "dry_run", "rtbh_review", "flowspec_review", "flowspec_handoff", "diversion_review", "diversion_receipt"},
	},
	"results": {plane: "postgres:results", disposition: subjectTableNoSubject},
	"role_bindings": {
		plane: "postgres:role_bindings", disposition: subjectTableDeleteMatches,
		exact: []string{"subject_id"},
	},
	"role_permissions":           {plane: "postgres:role_permissions", disposition: subjectTableNoSubject},
	"roles":                      {plane: "postgres:roles", disposition: subjectTableNoSubject},
	"rollout_events":             {plane: "postgres:rollout_events", disposition: subjectTableNoSubject},
	"rollout_plans":              {plane: "postgres:rollout_plans", disposition: subjectTableNoSubject},
	"cloud_topology_inventories": {plane: "postgres:cloud_topology_inventories", disposition: subjectTableNoSubject},
	"scim_tokens":                {plane: "postgres:scim_tokens", disposition: subjectTableNoSubject},
	"service_accounts": {
		plane: "postgres:service_accounts", disposition: subjectTableDeleteMatches,
		exact: []string{"id", "name"},
	},
	"sessions": {
		plane: "postgres:sessions", disposition: subjectTableDeleteMatches,
		exact: []string{"id", "user_id", "email"},
	},
	"siem_queue":    {plane: "postgres:siem_queue", disposition: subjectTableDeleteMatches, contains: []string{"event"}},
	"siem_delivery": {plane: "postgres:siem_delivery", disposition: subjectTableNoSubject},
	// FX-48: the tenant's own OpenSLO definitions (selectors, objectives,
	// windows); who changed them is in the audit stream, not this table.
	"slo_definitions": {plane: "postgres:slo_definitions", disposition: subjectTableNoSubject},
	// Zones and rules of the tenant's own network, never a person's address.
	"segmentation_policies": {plane: "postgres:segmentation_policies", disposition: subjectTableNoSubject},
	"teams":                 {plane: "postgres:teams", disposition: subjectTableNoSubject},
	// FX-48: the tenant's own cost maps (prefixes, zones, services, teams and
	// budgets); who changed them is in the audit stream.
	"tenant_cost_maps": {plane: "postgres:tenant_cost_maps", disposition: subjectTableNoSubject},
	"tenant_idp":       {plane: "postgres:tenant_idp", disposition: subjectTableNoSubject},
	// G2: the tenant's SAML IdP metadata (public by nature) and the IDs of
	// assertions already used; neither holds a subject-bearing column.
	"tenant_saml_settings": {plane: "postgres:tenant_saml_settings", disposition: subjectTableNoSubject},
	"saml_assertion_uses":  {plane: "postgres:saml_assertion_uses", disposition: subjectTableNoSubject},
	// G3: console discovery scans (collector, private ranges, credential
	// names) and the devices that answered (SNMP system data); no
	// subject-bearing column.
	"device_discovery_jobs":    {plane: "postgres:device_discovery_jobs", disposition: subjectTableNoSubject},
	"device_discovery_results": {plane: "postgres:device_discovery_results", disposition: subjectTableNoSubject},
	// G9: the tenant's central test-set version — tenant_id, a counter and a
	// timestamp; no subject-bearing column. Erased with the tenant.
	"tenant_test_set_versions": {plane: "postgres:tenant_test_set_versions", disposition: subjectTableNoSubject},
	"tests":                    {plane: "postgres:tests", disposition: subjectTableNoSubject},
	"users": {
		plane: "identity", disposition: subjectTableDeleteMatches,
		exact: []string{"id", "email", "user_name", "external_id"},
	},
	"webhook_deliveries": {plane: "postgres:webhook_deliveries", disposition: subjectTableNoSubject},
}

// ExportSubject writes a subject-scoped portability bundle. Reads are tenant
// scoped first; the subject filter is applied only inside the caller's tenant.
func (e *Engine) ExportSubject(ctx context.Context, tenantID, subject string, w io.Writer, redact bool) (SubjectManifest, error) {
	ctx = tenancy.WithSiloTableLock(ctx) // D-73
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return SubjectManifest{}, fmt.Errorf("tenantlife: subject export requires a non-empty subject")
	}
	pol, policyErr := govern.PolicyForStrict(ctx, tenantID)
	if policyErr != nil {
		return SubjectManifest{}, fmt.Errorf("tenantlife: subject export governance policy read failed: %w", policyErr)
	}
	redact = redact || pol.RedactExport
	if redact && pol.RedactFrom == govern.ClassUnset {
		pol.RedactFrom = govern.ClassPII
	}
	man := SubjectManifest{
		FormatVersion: 1,
		TenantID:      tenantID,
		SubjectHash:   audit.SubjectErasureHash(tenantID, subject),
		ExportedAt:    e.now().UTC(),
		Redacted:      redact,
		Notes: []string{
			"Subject export filters only rows inside this tenant; it is not a cross-tenant search.",
			ordinaryPortabilityFlowCacheNote,
			"Immutable audit rows keep their chain fields but are serialized through the canonical privacy projection; the matching hash-only erasure marker remains portable evidence.",
		},
	}
	if redact {
		man.Notes = append(man.Notes, "This subject export is redacted with the tenant governance policy.")
	}

	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)

	x := subjectExportContext{ctx: ctx, tenantID: tenantID, subject: subject, tw: tw, man: &man, pol: pol, redact: redact}
	for _, step := range []func(*subjectExportContext) error{
		e.exportSubjectPostgres,
		e.exportSubjectFlows,
		e.exportSubjectCounters,
		e.exportSubjectOtel,
		e.exportSubjectTSDB,
		e.exportSubjectTopology,
		e.exportSubjectEBPF,
		e.exportSubjectEndpoint,
	} {
		if err := step(&x); err != nil {
			return man, err
		}
	}

	mb, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return man, err
	}
	if err := writeTarFile(tw, "manifest.json", mb, man.ExportedAt); err != nil {
		return man, err
	}
	if err := tw.Close(); err != nil {
		return man, err
	}
	if err := gz.Close(); err != nil {
		return man, err
	}
	if e.audit != nil {
		var rows int64
		for _, p := range man.Planes {
			rows += p.Rows
		}
		if err := e.audit(ctx, tenantID, "privacy.subject_export", tenantID, map[string]any{
			"subject_hash": man.SubjectHash, "planes": len(man.Planes), "rows": rows, "redacted": man.Redacted,
		}); err != nil {
			return man, fmt.Errorf("tenantlife: subject export audit append failed: %w", err)
		}
	}
	return man, nil
}

type subjectExportContext struct {
	counterAliases []string
	ctx            context.Context
	tenantID       string
	subject        string
	tw             *tar.Writer
	man            *SubjectManifest
	pol            govern.Policy
	redact         bool
}

func (x *subjectExportContext) writeJSONL(path string, buf *bytes.Buffer, rows int64) error {
	if rows == 0 {
		return nil
	}
	out := buf.Bytes()
	if x.redact {
		out = govern.RedactJSONL(x.pol, out)
	}
	return writeTarFile(x.tw, path, out, x.man.ExportedAt)
}

func (e *Engine) exportSubjectPostgres(x *subjectExportContext) error {
	if e.pool == nil {
		return nil
	}
	tables, err := e.tenantOwnedTables(x.ctx)
	if err != nil {
		return err
	}
	classified, err := classifySubjectPostgresTables(tables)
	if err != nil {
		return err
	}
	policies := make(map[string]subjectTablePolicy, len(classified))
	for _, table := range classified {
		policies[table.name] = table.policy
	}
	tctx := tenancy.WithTenant(x.ctx, tenancy.ID(x.tenantID))
	var flowAliases subjectAliasSet
	if err := tenancy.InTenant(tctx, e.pool, func(ctx context.Context, sc tenancy.Scope) error {
		captured, err := e.captureSubjectAliases(ctx, sc, x.subject)
		flowAliases = captured.aliases
		return err
	}); err != nil {
		return fmt.Errorf("tenantlife: capture subject export aliases: %w", err)
	}
	x.counterAliases = flowAliases.values()
	subject := []byte(strings.ToLower(x.subject))
	subjectHash := audit.SubjectErasureHash(x.tenantID, x.subject)
	for _, table := range tables {
		policy := policies[table]
		if policy.disposition == subjectTableDeleteMatches && !flowQuerySubjectTable(table) || policy.disposition == subjectTableReportChunks {
			count, err := streamPlaneToTar(x.tw, "postgres/"+table+".jsonl", x.man.ExportedAt, x.redact, x.pol, func(w io.Writer) (int64, error) {
				return e.exportClassifiedSubjectRows(tctx, x.tenantID, table, policy, flowAliases, w)
			})
			if err != nil {
				return fmt.Errorf("tenantlife: classified subject export %s: %w", table, err)
			}
			if count > 0 {
				x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: policy.plane, Status: SubjectStatusExported, Rows: count,
					Notes: "same classified subject fields as erasure; report owners and chunks use tenant-composite parents"})
			}
			continue
		}

		if policy.disposition == subjectTableDerivedFlowCache {
			x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: policy.plane, Status: SubjectStatusCoveredByPlane, Notes: ordinaryPortabilityFlowCacheNote})
			continue
		}
		if policy.disposition == subjectTableDiscardStaging {
			x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: policy.plane, Status: SubjectStatusCoveredByPlane,
				Notes: "short-lived working copies are excluded from subject export and purged on subject erasure"})
			continue
		}
		if policy.disposition == subjectTableRetainEncryptedEvidence {
			x.man.Planes = append(x.man.Planes, SubjectPlaneResult{
				Plane:  policy.plane,
				Status: SubjectStatusRetainedIR,
				Notes:  "excluded from ordinary subject export; retained ciphertext is revealable only through audited IR separation of duty",
			})
			continue
		}
		if table == "device_syslog_replay" && policy.disposition == subjectTableNoSubject {
			// The request role can INSERT replay claims but cannot read them.
			// This table has no subject-bearing field, so a generic substring
			// scan would only turn a legitimate export into a permission error.
			x.man.Planes = append(x.man.Planes, SubjectPlaneResult{
				Plane: policy.plane, Status: SubjectStatusCoveredByPlane,
				Notes: "random nonce replay claims have no data-subject field",
			})
			continue
		}
		if flowQuerySubjectTable(table) {
			count, err := streamPlaneToTar(x.tw, "postgres/"+table+".jsonl", x.man.ExportedAt, x.redact, x.pol, func(w io.Writer) (int64, error) {
				return e.exportFlowQuerySubject(tctx, x.tenantID, table, flowAliases, w)
			})
			if err != nil {
				return fmt.Errorf("tenantlife: decoded subject export %s: %w", table, err)
			}
			if count > 0 {
				x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: "postgres:" + table, Status: SubjectStatusExported, Rows: count})
			}
			continue
		}
		var buf bytes.Buffer
		var count int64
		err := tenancy.InTenant(tctx, e.pool, func(ctx context.Context, sc tenancy.Scope) error {
			if table == "audit_events" {
				var err error
				count, err = appendProjectedAuditJSONL(
					ctx,
					sc,
					&buf,
					func(event audit.Event, projected []byte) bool {
						if bytes.Contains(
							bytes.ToLower(projected),
							subject,
						) {
							return true
						}
						hash, _ := event.Data["subject_hash"].(string)
						return event.Action == audit.SubjectErasureAction &&
							hash == subjectHash
					},
				)
				return err
			}
			query := `SELECT row_to_json(t) FROM ` + pgIdent(table) + ` t`
			var args []any
			if table == "audit_subject_erasures" {
				// Projection rows intentionally contain no plaintext subject,
				// so generic JSON substring matching can never find them.
				// Match the same tenant-bound one-way hash used at write time;
				// RLS still provides the outer tenant boundary.
				query += ` WHERE subject_hash = $1`
				args = append(args, subjectHash)
			}
			rows, err := sc.Q.Query(ctx, query, args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var raw []byte
				if err := rows.Scan(&raw); err != nil {
					return err
				}
				if table != "audit_subject_erasures" &&
					!bytes.Contains(bytes.ToLower(raw), subject) {
					continue
				}
				buf.Write(raw)
				buf.WriteByte('\n')
				count++
			}
			return rows.Err()
		})
		if err != nil {
			return fmt.Errorf("tenantlife: subject export %s: %w", table, err)
		}
		if err := x.writeJSONL("postgres/"+table+".jsonl", &buf, count); err != nil {
			return err
		}
		if count > 0 {
			x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: "postgres:" + table, Status: SubjectStatusExported, Rows: count})
		}
	}
	return nil
}

func (e *Engine) exportSubjectFlows(x *subjectExportContext) error {
	if e.flows == nil {
		x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: "flows", Status: SubjectStatusNotDeployed, Notes: "store not deployed"})
		return nil
	}
	var all, filtered bytes.Buffer
	if _, err := e.flows.ExportTenant(x.ctx, x.tenantID, &all); err != nil {
		return fmt.Errorf("tenantlife: subject export flows: %w", err)
	}
	n := filterJSONLLines(&filtered, all.Bytes(), x.subject)
	if err := x.writeJSONL("flows.jsonl", &filtered, n); err != nil {
		return err
	}
	x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: "flows", Status: SubjectStatusExported, Rows: n})
	if retained, ok := flowstore.RetainedExporterOf(e.flows); ok {
		n, err := streamPlaneToTar(x.tw, "flow_rollups.jsonl", x.man.ExportedAt, x.redact, x.pol, func(w io.Writer) (int64, error) {
			return retained.ExportRetainedSubject(x.ctx, x.tenantID, x.subject, w)
		})
		if err != nil {
			return fmt.Errorf("tenantlife: subject export retained flows: %w", err)
		}
		x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: "flow_rollups", Status: SubjectStatusExported, Rows: n, Notes: "retained-input coverage marker preserved; may overlap raw flows"})
	}

	return nil
}

func (e *Engine) exportSubjectOtel(x *subjectExportContext) error {
	ox, ok := e.otel.(otelSubjectExporter)
	if e.otel == nil {
		x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: "otel", Status: SubjectStatusNotDeployed, Notes: "store not deployed"})
		return nil
	}
	if !ok {
		x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: "otel", Status: SubjectStatusNotCapable, Notes: "store is deployed but not subject-export capable"})
		return nil
	}
	var spans, logs bytes.Buffer
	sn, ln, err := ox.ExportSubject(x.ctx, x.tenantID, x.subject, &spans, &logs)
	if err != nil {
		return fmt.Errorf("tenantlife: subject export otel: %w", err)
	}
	if err := x.writeJSONL("otel_spans.jsonl", &spans, sn); err != nil {
		return err
	}
	if err := x.writeJSONL("otel_logs.jsonl", &logs, ln); err != nil {
		return err
	}
	x.man.Planes = append(x.man.Planes,
		SubjectPlaneResult{Plane: "otel_spans", Status: SubjectStatusExported, Rows: sn},
		SubjectPlaneResult{Plane: "otel_logs", Status: SubjectStatusExported, Rows: ln})
	return nil
}

func (e *Engine) exportSubjectTSDB(x *subjectExportContext) error {
	tx, ok := e.tsdbW.(tsdbSubjectExporter)
	switch {
	case e.tsdbW == nil:
		x.man.Planes = append(x.man.Planes,
			SubjectPlaneResult{Plane: "tsdb_metrics", Status: SubjectStatusNotDeployed, Notes: "store not deployed"},
			SubjectPlaneResult{Plane: "rum", Status: SubjectStatusNotDeployed, Notes: "RUM metrics store not deployed"},
		)
		return nil
	case !ok:
		x.man.Planes = append(x.man.Planes,
			SubjectPlaneResult{Plane: "tsdb_metrics", Status: SubjectStatusNotCapable, Notes: "remote TSDB exports are aggregate label-set/federation owned; age-out follows the external TSDB retention clock"},
			SubjectPlaneResult{Plane: "rum", Status: SubjectStatusNotCapable, Notes: "RUM is stored as TSDB aggregates; remote TSDB subject export requires operator Prometheus/VictoriaMetrics federation"},
		)
		return nil
	}
	var tsdb bytes.Buffer
	n, err := tx.ExportSubject(x.ctx, x.tenantID, x.subject, &tsdb)
	if err != nil {
		return fmt.Errorf("tenantlife: subject export tsdb: %w", err)
	}
	if err := x.writeJSONL("tsdb_metrics.jsonl", &tsdb, n); err != nil {
		return err
	}
	x.man.Planes = append(x.man.Planes,
		SubjectPlaneResult{Plane: "tsdb_metrics", Status: SubjectStatusExported, Rows: n, Notes: "metric names and label values are subject-filtered inside the tenant"},
		SubjectPlaneResult{Plane: "rum", Status: SubjectStatusCoveredByPlane, Rows: n, Notes: "RUM host/path metrics are covered by tsdb_metrics when their labels match; client IP and user-agent are never stored"},
	)
	return nil
}

func (e *Engine) exportSubjectTopology(x *subjectExportContext) error {
	tx, ok := e.topo.(topologySubjectExporter)
	switch {
	case e.topo == nil:
		x.man.Planes = append(x.man.Planes,
			SubjectPlaneResult{Plane: "topology", Status: SubjectStatusNotDeployed, Notes: "store not deployed"},
			SubjectPlaneResult{Plane: "device", Status: SubjectStatusNotDeployed, Notes: "topology/device graph not deployed"},
		)
		return nil
	case !ok:
		x.man.Planes = append(x.man.Planes,
			SubjectPlaneResult{Plane: "topology", Status: SubjectStatusNotCapable, Notes: "topology store is deployed but not subject-export capable; derived labels age out by retention"},
			SubjectPlaneResult{Plane: "device", Status: SubjectStatusNotCapable, Notes: "device-derived labels are in a topology backend without subject export; age out by retention"},
		)
		return nil
	}
	var topo bytes.Buffer
	nodes, edges, deviceNodes, err := tx.ExportSubject(x.tenantID, x.subject, &topo)
	if err != nil {
		return fmt.Errorf("tenantlife: subject export topology: %w", err)
	}
	if err := x.writeJSONL("topology_subject.jsonl", &topo, nodes+edges); err != nil {
		return err
	}
	x.man.Planes = append(x.man.Planes,
		SubjectPlaneResult{Plane: "topology", Status: SubjectStatusExported, Rows: nodes + edges, Notes: "bounded derived graph labels are subject-filtered inside the tenant"},
		SubjectPlaneResult{Plane: "device", Status: SubjectStatusExported, Rows: deviceNodes, Notes: "device-derived identity labels live in topology device nodes and are counted separately"},
	)
	return nil
}

func (e *Engine) exportSubjectEBPF(x *subjectExportContext) error {
	ex, ok := e.ebpf.(ebpfSubjectExporter)
	switch {
	case e.ebpf == nil:
		x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: "ebpf", Status: SubjectStatusNotDeployed, Notes: "store not deployed"})
		return nil
	case !ok:
		x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: "ebpf", Status: SubjectStatusNotCapable, Notes: "eBPF aggregate backend is deployed but not subject-export capable; age-out follows eBPF retention"})
		return nil
	}
	var ebpf bytes.Buffer
	n, err := ex.ExportSubject(x.ctx, x.tenantID, x.subject, &ebpf)
	if err != nil {
		return fmt.Errorf("tenantlife: subject export ebpf: %w", err)
	}
	if err := x.writeJSONL("ebpf_edges.jsonl", &ebpf, n); err != nil {
		return err
	}
	x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: "ebpf", Status: SubjectStatusExported, Rows: n, Notes: "workload aggregate labels are subject-filtered inside the tenant"})
	return nil
}

func (e *Engine) exportSubjectEndpoint(x *subjectExportContext) error {
	ex, ok := e.endpointRetention.(endpointSubjectExporter)
	switch {
	case e.endpointRetention == nil:
		x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: "endpoint", Status: SubjectStatusNotDeployed, Notes: "store not deployed"})
		return nil
	case !ok:
		x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: "endpoint", Status: SubjectStatusNotCapable, Notes: "endpoint latest-view backend is deployed but not subject-export capable; age-out follows derived identity retention"})
		return nil
	}
	var endpoints bytes.Buffer
	n, err := ex.ExportSubject(x.tenantID, x.subject, &endpoints)
	if err != nil {
		return fmt.Errorf("tenantlife: subject export endpoint: %w", err)
	}
	if err := x.writeJSONL("endpoint_subject.jsonl", &endpoints, n); err != nil {
		return err
	}
	x.man.Planes = append(x.man.Planes, SubjectPlaneResult{Plane: "endpoint", Status: SubjectStatusExported, Rows: n, Notes: "bounded endpoint latest-view labels are subject-filtered inside the tenant"})
	return nil
}

// EraseSubject runs the subject erasure workflow across every classified
// tenant-owned PostgreSQL table plus the attached telemetry planes. It never
// rewrites audit history; append-only markers make future audit reads/exports
// project the subject and its stable aliases while preserving prev_hash/hash.
func (e *Engine) EraseSubject(ctx context.Context, tenantID, subject, actor, reason string) (SubjectErasureReport, error) {
	ctx = tenancy.WithSiloTableLock(ctx) // D-73: one transaction across every table
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return SubjectErasureReport{}, fmt.Errorf("tenantlife: subject erasure requires a non-empty subject")
	}
	if actor == "" {
		actor = "system"
	}
	rep := SubjectErasureReport{
		FormatVersion: 1,
		TenantID:      tenantID,
		SubjectHash:   audit.SubjectErasureHash(tenantID, subject),
		Actor:         actor,
		Reason:        strings.TrimSpace(reason),
		StartedAt:     e.now().UTC(),
		Complete:      true,
	}
	fail := func(plane, note string) {
		rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: plane, Status: SubjectStatusFailed, Remaining: -1, Notes: note})
		rep.Complete = false
	}

	counterAliases := []string{subject}
	destructiveSubjectValidated := false
	if e.pool != nil {
		deleted, aliases, err := e.eraseSubjectPostgres(
			ctx,
			tenantID,
			subject,
			actor,
			reason,
		)
		if err != nil {
			fail("postgres", err.Error())
		} else {
			rep.Planes = append(rep.Planes, deleted...)
			destructiveSubjectValidated = true
			counterAliases = aliases
			rep.Planes = append(rep.Planes, SubjectPlaneResult{
				Plane: "audit", Status: SubjectStatusProjected, Projected: true,
				Notes: fmt.Sprintf("append-only privacy.subject_erase markers recorded atomically for %d stable subject aliases", len(aliases)),
			})
		}
	} else {
		rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: "postgres", Status: SubjectStatusNotDeployed, Notes: "store not deployed"})
		if isSafeContainsIdentifier(subject) {
			destructiveSubjectValidated = true
		} else {
			fail(
				"subject_validation",
				"subject does not resolve through a deployed directory and is not an unambiguous email, UUID, IP address, or URI",
			)
		}
	}

	// A failed directory/schema validation is an authorization failure for the
	// destructive selector, not permission to try the same unsafe substring in
	// less-structured telemetry stores. Preserve the failed request on the
	// provider audit stream, but do not mutate any downstream plane.
	if !destructiveSubjectValidated {
		return e.finalizeSubjectErasureReport(ctx, actor, rep)
	}

	mutate := func(ctx context.Context) error {
		e.eraseSubjectCounters(ctx, tenantID, counterAliases, &rep)
		e.eraseSubjectTelemetry(ctx, tenantID, subject, &rep)
		if !subjectErasurePlanesComplete(rep.Planes) {
			return fmt.Errorf("tenantlife: source erasure incomplete; result cache remains invalidated")
		}
		return nil
	}
	if e.pool != nil || e.flowSnapshots != nil {
		lifecycle := e.flowSnapshots
		if lifecycle == nil {
			lifecycle = flowsnapshot.NewLifecycle(e.pool, e.objects, tenancy.NewPostgresWriterFence(e.pool))
		}
		if err := lifecycle.Invalidate(ctx, tenantID, mutate); err != nil {
			fail("flow_query_cache", err.Error())
		} else {
			rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: "flow_query_cache", Status: SubjectStatusDeleted, Remaining: 0, Notes: "derived result objects verified absent in both tenant namespaces; prior cursors invalidated"})
		}
	} else {
		_ = mutate(ctx)
		rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: "flow_query_cache", Status: SubjectStatusNotDeployed, Notes: "durable result cache not deployed"})
	}

	// Derive completeness from the final plane receipts instead of relying on
	// every branch to remember a side effect. This is fail closed for deployed
	// backends that honestly report not_capable and for any future unknown
	// erasure status.
	return e.finalizeSubjectErasureReport(ctx, actor, rep)
}

// eraseSubjectTelemetry runs only after selector validation and, when deployed,
// inside the result-cache invalidation lease. Cache builders cannot race this
// deletion into a newly published result containing erased input.
func (e *Engine) eraseSubjectTelemetry(ctx context.Context, tenantID, subject string, rep *SubjectErasureReport) {
	fail := func(plane, note string) {
		rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: plane, Status: SubjectStatusFailed, Remaining: -1, Notes: note})
		rep.Complete = false
	}

	if fd, ok := e.flows.(flowSubjectDeleter); ok {
		deleted, remaining, err := fd.DeleteSubject(ctx, tenantID, subject)
		if err != nil {
			fail("flows", err.Error())
		} else {
			rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: "flows", Status: SubjectStatusDeleted, Deleted: deleted, Remaining: remaining})
			if remaining != 0 {
				rep.Complete = false
			}
		}
	} else if e.flows == nil {
		rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: "flows", Status: SubjectStatusNotDeployed, Notes: "store not deployed"})
	} else {
		fail("flows", "store is deployed but not subject-erase capable")
	}

	if od, ok := e.otel.(otelSubjectDeleter); ok {
		deleted, remaining, err := od.EraseSubject(ctx, tenantID, subject)
		if err != nil {
			fail("otel", err.Error())
		} else {
			rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: "otel", Status: SubjectStatusDeleted, Deleted: int64(deleted), Remaining: int64(remaining)})
			if remaining != 0 {
				rep.Complete = false
			}
		}
	} else if e.otel == nil {
		rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: "otel", Status: SubjectStatusNotDeployed, Notes: "store not deployed"})
	} else {
		fail("otel", "store is deployed but not subject-erase capable")
	}
	if td, ok := e.tsdbW.(tsdbSubjectDeleter); ok {
		deleted, remaining, err := td.DeleteSubject(ctx, tenantID, subject)
		if err != nil {
			fail("tsdb_metrics", err.Error())
		} else {
			rep.Planes = append(rep.Planes,
				SubjectPlaneResult{Plane: "tsdb_metrics", Status: SubjectStatusDeleted, Deleted: deleted, Remaining: remaining, Notes: "metric names and label values are subject-filtered inside the tenant"},
				SubjectPlaneResult{Plane: "rum", Status: SubjectStatusCoveredByPlane, Deleted: deleted, Remaining: remaining, Notes: "RUM host/path metrics are covered by tsdb_metrics; raw browser IP and user-agent are never stored"},
			)
			if remaining != 0 {
				rep.Complete = false
			}
		}
	} else if e.tsdbW == nil {
		rep.Planes = append(rep.Planes,
			SubjectPlaneResult{Plane: "tsdb_metrics", Status: SubjectStatusNotDeployed, Notes: "store not deployed"},
			SubjectPlaneResult{Plane: "rum", Status: SubjectStatusNotDeployed, Notes: "RUM metrics store not deployed"},
		)
	} else {
		rep.Planes = append(rep.Planes,
			SubjectPlaneResult{Plane: "tsdb_metrics", Status: SubjectStatusNotCapable, Notes: "remote TSDB subject deletion requires operator delete_series by exported label-set or retention age-out"},
			SubjectPlaneResult{Plane: "rum", Status: SubjectStatusNotCapable, Notes: "RUM is stored as TSDB aggregates; remote TSDB deletion follows TSDB delete_series/retention"},
		)
	}
	if td, ok := e.topo.(topologySubjectDeleter); ok {
		deleted, remaining, deviceDeleted, deviceRemaining := td.DeleteSubject(tenantID, subject)
		rep.Planes = append(rep.Planes,
			SubjectPlaneResult{Plane: "topology", Status: SubjectStatusDeleted, Deleted: deleted, Remaining: remaining, Notes: "bounded derived graph labels are subject-filtered inside the tenant"},
			SubjectPlaneResult{Plane: "device", Status: SubjectStatusDeleted, Deleted: deviceDeleted, Remaining: deviceRemaining, Notes: "device-derived identity labels live in topology device nodes and are counted separately"},
		)
		if remaining != 0 || deviceRemaining != 0 {
			rep.Complete = false
		}
	} else if e.topo == nil {
		rep.Planes = append(rep.Planes,
			SubjectPlaneResult{Plane: "topology", Status: SubjectStatusNotDeployed, Notes: "store not deployed"},
			SubjectPlaneResult{Plane: "device", Status: SubjectStatusNotDeployed, Notes: "topology/device graph not deployed"},
		)
	} else {
		rep.Planes = append(rep.Planes,
			SubjectPlaneResult{Plane: "topology", Status: SubjectStatusNotCapable, Notes: "topology store is deployed but not subject-erase capable; derived labels age out by retention"},
			SubjectPlaneResult{Plane: "device", Status: SubjectStatusNotCapable, Notes: "device-derived labels are in a topology backend without subject erase; age out by retention"},
		)
	}
	if ed, ok := e.ebpf.(ebpfSubjectDeleter); ok {
		deleted, remaining, err := ed.DeleteSubject(ctx, tenantID, subject)
		if err != nil {
			fail("ebpf", err.Error())
		} else {
			rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: "ebpf", Status: SubjectStatusDeleted, Deleted: deleted, Remaining: remaining, Notes: "workload aggregate labels are subject-filtered inside the tenant"})
			if remaining != 0 {
				rep.Complete = false
			}
		}
	} else if e.ebpf == nil {
		rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: "ebpf", Status: SubjectStatusNotDeployed, Notes: "store not deployed"})
	} else {
		rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: "ebpf", Status: SubjectStatusNotCapable, Notes: "eBPF aggregate backend is deployed but not subject-erase capable; age-out follows eBPF retention"})
	}
	if ed, ok := e.endpointRetention.(endpointSubjectDeleter); ok {
		deleted, remaining := ed.DeleteSubject(tenantID, subject)
		rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: "endpoint", Status: SubjectStatusDeleted, Deleted: deleted, Remaining: remaining, Notes: "bounded endpoint latest-view labels are subject-filtered inside the tenant"})
		if remaining != 0 {
			rep.Complete = false
		}
	} else if e.endpointRetention == nil {
		rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: "endpoint", Status: SubjectStatusNotDeployed, Notes: "store not deployed"})
	} else {
		rep.Planes = append(rep.Planes, SubjectPlaneResult{Plane: "endpoint", Status: SubjectStatusNotCapable, Notes: "endpoint latest-view backend is deployed but not subject-erase capable; age-out follows derived identity retention"})
	}
}

func (e *Engine) finalizeSubjectErasureReport(
	ctx context.Context,
	actor string,
	rep SubjectErasureReport,
) (SubjectErasureReport, error) {
	rep.Complete = subjectErasurePlanesComplete(rep.Planes)
	rep.FinishedAt = e.now().UTC()
	rep.ReportSHA256 = rep.hash()
	if e.audit != nil {
		if err := e.audit(ctx, actor, "privacy.subject_erase", rep.TenantID, map[string]any{
			"subject_hash": rep.SubjectHash, "complete": rep.Complete, "report_sha256": rep.ReportSHA256,
			"planes": len(rep.Planes),
		}); err != nil {
			return rep, fmt.Errorf("tenantlife: subject erasure audit append failed: %w", err)
		}
	}
	return rep, nil
}

func subjectErasurePlanesComplete(planes []SubjectPlaneResult) bool {
	if len(planes) == 0 {
		return false
	}
	for _, plane := range planes {
		if plane.Remaining != 0 {
			return false
		}
		switch plane.Status {
		case SubjectStatusDeleted,
			SubjectStatusCoveredByPlane,
			SubjectStatusRetainedIR,
			SubjectStatusProjected,
			SubjectStatusNotDeployed:
			// These statuses either prove the subject is gone from a deployed
			// plane, explicitly preserve separately encrypted evidence, or
			// state that no such plane exists in this deployment.
		default:
			return false
		}
	}
	return true
}

func (e *Engine) eraseSubjectPostgres(
	ctx context.Context,
	tenantID, subject, actor, reason string,
) ([]SubjectPlaneResult, []string, error) {
	tctx := tenancy.WithTenant(ctx, tenancy.ID(tenantID))
	var (
		out     []SubjectPlaneResult
		aliases = newSubjectAliasSet(subject)
	)
	err := tenancy.InTenant(tctx, e.pool, func(ctx context.Context, sc tenancy.Scope) error {
		// Ordinary audited mutations lock the tenant audit stream before their
		// subject-bearing rows. Taking that same lock before catalog discovery
		// and deletion prevents the inverse row-lock → audit-lock order.
		if err := audit.LockTenantStream(ctx, sc.Q, tenantID); err != nil {
			return fmt.Errorf("lock tenant audit stream before subject erasure: %w", err)
		}
		liveTables, err := subjectTenantOwnedTables(ctx, sc)
		if err != nil {
			return fmt.Errorf("discover tenant-owned tables: %w", err)
		}
		classified, err := classifySubjectPostgresTables(liveTables)
		if err != nil {
			return err
		}

		captured, err := e.captureSubjectAliases(ctx, sc, subject)
		if err != nil {
			return err
		}
		aliases = captured.aliases

		// The marker commits with the derived report deletion. Captures from
		// before this transaction can never republish erased source rows;
		// captures during telemetry erasure fail closed even without a cache.
		if err := flowsnapshot.InvalidateSourceGenerationInScope(ctx, sc); err != nil {
			return fmt.Errorf("invalidate derived source generation before subject erasure: %w", err)
		}

		locatorsDeleted, err := store.DeleteSubjectCredentialLocatorsScoped(
			ctx, sc, captured.sessionIDs, captured.mcpTokenIDs,
		)
		if err != nil {
			return fmt.Errorf("erase subject credential locators: %w", err)
		}
		out = append(out, SubjectPlaneResult{
			Plane: "postgres:credential_locators", Status: SubjectStatusDeleted,
			Deleted: locatorsDeleted, Remaining: 0,
			Notes: "tenant-GUC-checked global session/MCP locators removed by captured credential UUID",
		})

		for _, table := range classified {
			switch table.policy.disposition {
			case subjectTableProjectMatches:
				continue
			case subjectTableDerivedFlowCache:
				// The cache lease and physical object purge run after directory
				// validation; never delete the generation row here.
				continue
			case subjectTableDiscardStaging:
				result, err := eraseSubjectProtocolStaging(ctx, sc, table, tenantID)
				if err != nil {
					return err
				}
				out = append(out, result)
				continue
			case subjectTableReportChunks:
				// Every source-aware parent is invalidated first. Clear and
				// verify residual sidecars. Surviving unrelated static documents
				// retain their complete bytes; subject-owned parents cascade.
				ident := pgIdent(table.name)
				residual := `NOT EXISTS (SELECT 1 FROM dashboard_report_artifacts report_parent
 WHERE report_parent.tenant_id=subject_row.tenant_id AND report_parent.id=subject_row.artifact_id
 AND report_parent.body_storage='document-chunks' AND report_parent.source_capture IS NULL)`
				tag, err := sc.Q.Exec(ctx, `DELETE FROM `+ident+` AS subject_row WHERE subject_row.tenant_id=$1 AND `+residual, tenantID)
				if err != nil {
					return fmt.Errorf("erase derived report chunks: %w", err)
				}
				var remaining int64
				if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM `+ident+` AS subject_row WHERE subject_row.tenant_id=$1 AND `+residual, tenantID).Scan(&remaining); err != nil {
					return fmt.Errorf("verify derived report chunk erasure: %w", err)
				}
				if remaining != 0 {
					return fmt.Errorf("verify derived report chunk erasure: %d remain", remaining)
				}
				out = append(out, SubjectPlaneResult{Plane: table.policy.plane, Status: SubjectStatusDeleted,
					Deleted: tag.RowsAffected(), Remaining: 0, Notes: "source-aware derived report bytes invalidated; unrelated static documents preserved; parent cascade may account for deleted rows"})
				continue
			case subjectTableNoSubject:
				out = append(out, SubjectPlaneResult{
					Plane: table.policy.plane, Status: SubjectStatusCoveredByPlane,
					Notes: "live-schema policy declares no first-class data-subject field",
				})
				continue
			case subjectTableRetainEncryptedEvidence:
				out = append(out, SubjectPlaneResult{
					Plane: table.policy.plane, Status: SubjectStatusRetainedIR,
					Notes: "encrypted incident-response evidence retained; ordinary subject lifecycle cannot read, decrypt, or delete it",
				})
				continue
			}
			if flowQuerySubjectTable(table.name) {
				deleted, remaining, err := eraseFlowQuerySubjectRows(ctx, sc, table.name, aliases)
				if err != nil {
					return fmt.Errorf("erase decoded subject configuration in %s: %w", table.name, err)
				}
				out = append(out, SubjectPlaneResult{
					Plane: table.policy.plane, Status: SubjectStatusDeleted,
					Deleted: deleted, Remaining: remaining,
					Notes: "classified exact identity and decoded text/JSON matches count-verified after deletion",
				})
				continue
			}
			ident := pgIdent(table.name)
			cleared, err := clearSubjectColumn(ctx, sc, ident, tenantID, aliases, table.policy)
			if err != nil {
				return fmt.Errorf("take the erased subject out of %s: %w", table.name, err)
			}
			predicate := subjectTableErasurePredicate(table.policy)
			matchArgs := subjectTableMatchArgs(tenantID, aliases, table.policy)
			tag, err := sc.Q.Exec(ctx,
				`DELETE FROM `+ident+` AS subject_row
				  WHERE subject_row.tenant_id = $1
				    AND `+predicate,
				matchArgs...)
			if err != nil {
				return fmt.Errorf("erase classified subject rows from %s: %w", table.name, err)
			}
			var remaining int64
			if err := sc.Q.QueryRow(ctx,
				`SELECT count(*) FROM `+ident+` AS subject_row
				  WHERE subject_row.tenant_id = $1
				    AND `+predicate,
				matchArgs...).Scan(&remaining); err != nil {
				return fmt.Errorf("verify classified subject rows in %s: %w", table.name, err)
			}
			notes := "explicit subject columns count-verified after deletion"
			if cleared > 0 {
				notes += fmt.Sprintf("; %d rows about something else stay, without the subject", cleared)
			}
			if table.policy.derivedReports {
				notes = "subject-owned legacy reports and all source-aware derived reports invalidated; opaque binary copies cannot prove absence of the erased subject"
			}
			out = append(out, SubjectPlaneResult{
				Plane: table.policy.plane, Status: SubjectStatusDeleted,
				Deleted: tag.RowsAffected(), Remaining: remaining,
				Notes: notes,
			})
			if remaining != 0 {
				return fmt.Errorf("verify classified subject rows in %s: %d remain", table.name, remaining)
			}
		}

		// Re-read the catalog before commit. PostgreSQL READ COMMITTED sees a
		// table added by a concurrent migration; returning an error rolls every
		// deletion back rather than certifying a stale schema snapshot.
		afterTables, err := subjectTenantOwnedTables(ctx, sc)
		if err != nil {
			return fmt.Errorf("recheck tenant-owned tables: %w", err)
		}
		if !equalStringSets(liveTables, afterTables) {
			return fmt.Errorf("tenantlife: tenant-owned table set changed during subject erasure")
		}
		if e.appendSubjectErasure == nil {
			return fmt.Errorf("tenantlife: subject erasure audit appender is unavailable")
		}
		for _, alias := range aliases.values() {
			if _, err := e.appendSubjectErasure(
				ctx,
				sc,
				actor,
				alias,
				reason,
			); err != nil {
				return fmt.Errorf(
					"record subject erasure for stable alias: %w",
					err,
				)
			}
		}
		return nil
	})
	return out, aliases.values(), err
}

type classifiedSubjectTable struct {
	name   string
	policy subjectTablePolicy
}

func eraseSubjectProtocolStaging(ctx context.Context, sc tenancy.Scope, table classifiedSubjectTable, tenantID string) (SubjectPlaneResult, error) {
	ident := pgIdent(table.name)
	deleted, err := sc.Q.Exec(ctx, "DELETE FROM "+ident+" WHERE tenant_id=$1", tenantID)
	if err != nil {
		return SubjectPlaneResult{}, fmt.Errorf("erase working copies: %w", err)
	}
	var remaining int64
	if err := sc.Q.QueryRow(ctx, "SELECT count(*) FROM "+ident+" WHERE tenant_id=$1", tenantID).Scan(&remaining); err != nil {
		return SubjectPlaneResult{}, fmt.Errorf("verify the erasure of working copies: %w", err)
	}
	if remaining != 0 {
		return SubjectPlaneResult{}, fmt.Errorf("verify the erasure of working copies: %d rows remain", remaining)
	}
	return SubjectPlaneResult{Plane: table.policy.plane, Status: SubjectStatusDeleted, Deleted: deleted.RowsAffected(),
		Notes: "working copies purged under the source erasure fence"}, nil
}

// clearSubjectColumn takes a person out of rows that are about something else, and says how many there were.
func clearSubjectColumn(ctx context.Context, sc tenancy.Scope, ident, tenantID string, aliases subjectAliasSet, policy subjectTablePolicy) (int64, error) {
	if policy.clears == "" {
		return 0, nil
	}
	theirs := policy.clearPolicy()
	predicate, args := subjectTableMatchPredicate(theirs), subjectTableMatchArgs(tenantID, aliases, theirs)
	tag, err := sc.Q.Exec(ctx, `UPDATE `+ident+` AS subject_row SET `+policy.clearing+` WHERE subject_row.tenant_id = $1 AND `+predicate, args...)
	if err != nil {
		return 0, err
	}
	var remaining int64
	if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM `+ident+` AS subject_row WHERE subject_row.tenant_id = $1 AND `+predicate, args...).Scan(&remaining); err != nil {
		return 0, err
	}
	if remaining != 0 {
		return 0, fmt.Errorf("%d rows still name the subject", remaining)
	}
	return tag.RowsAffected(), nil
}

func classifySubjectPostgresTables(tables []string) ([]classifiedSubjectTable, error) {
	classified := make([]classifiedSubjectTable, 0, len(tables))
	var unknown []string
	for _, table := range tables {
		policy, ok := subjectPostgresTablePolicies[table]
		if !ok {
			unknown = append(unknown, table)
			continue
		}
		var valid bool
		switch policy.disposition {
		case subjectTableDeleteMatches:
			valid = len(policy.exact)+len(policy.contains) > 0
		case subjectTableProjectMatches,
			subjectTableNoSubject,
			subjectTableRetainEncryptedEvidence,
			subjectTableDerivedFlowCache,
			subjectTableDiscardStaging,
			subjectTableReportChunks:
			valid = len(policy.exact) == 0 && len(policy.contains) == 0
		default:
			valid = false
		}
		if !valid || strings.TrimSpace(policy.plane) == "" {
			unknown = append(unknown, table)
			continue
		}
		classified = append(classified, classifiedSubjectTable{name: table, policy: policy})
	}
	if len(unknown) != 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf(
			"tenantlife: subject erasure refuses unclassified tenant-owned tables: %s",
			strings.Join(unknown, ", "),
		)
	}
	sort.Slice(classified, func(i, j int) bool {
		return subjectTableSortKey(classified[i].name) < subjectTableSortKey(classified[j].name)
	})
	return classified, nil
}

func subjectTableSortKey(table string) string {
	// Delete a subject-owned dashboard view first so its CASCADE removes
	// schedules/artifacts without tripping the artifact->schedule RESTRICT edge.
	switch table {
	case "dashboard_views":
		return "dashboard_0_views"
	case "dashboard_report_artifacts":
		return "dashboard_1_report_artifacts"
	case "dashboard_report_artifact_chunks":
		return "dashboard_2_report_chunks"
	case "dashboard_report_schedules":
		return "dashboard_3_report_schedules"
	default:
		return table
	}
}

// Aliases are internal SQL identifiers, never request input. Schedule identity
// is meaningful only with the parent tenant, even though FORCE RLS applies too.
func subjectReportOwnerPredicate(alias string) string {
	return `(` + subjectExactPredicate(alias+`.generated_by`) + `
 OR EXISTS (SELECT 1 FROM dashboard_report_schedules report_schedule
 WHERE report_schedule.tenant_id=` + alias + `.tenant_id AND report_schedule.id=` + alias + `.schedule_id
	AND ` + subjectExactPredicate(`report_schedule.owner_id`) + `)
 OR EXISTS (SELECT 1 FROM dashboard_views report_view
 WHERE report_view.tenant_id=` + alias + `.tenant_id AND report_view.id=` + alias + `.dashboard_id
 AND EXISTS (SELECT 1 FROM unnest($3::text[]) AS assessment_subject(value)
 WHERE COALESCE(report_view.definition #>> '{client_report,assessment,preparer}','') ~ assessment_subject.value)))`
}

func subjectTableMatchPredicate(policy subjectTablePolicy) string {
	// Stable tenant + ordinary exact + text + typed-network exact arguments.
	// Explicit agent address members add a fifth inet-array argument.
	var parts []string
	if policy.disposition == subjectTableReportChunks {
		return `(($3::text[] IS NULL AND FALSE) OR EXISTS (
 SELECT 1 FROM dashboard_report_artifacts report_parent
 WHERE report_parent.tenant_id=subject_row.tenant_id AND report_parent.id=subject_row.artifact_id
   AND ` + subjectReportOwnerPredicate("report_parent") + `))`
	}
	if policy.derivedReports {
		return `(($3::text[] IS NULL AND FALSE) OR ` + subjectReportOwnerPredicate("subject_row") + `)`
	}
	if len(policy.exact) == 0 {
		parts = append(parts, `($2::text[] IS NULL AND FALSE)`, `($4::text[] IS NULL AND FALSE)`)
	}
	if len(policy.contains) == 0 {
		parts = append(parts, `($3::text[] IS NULL AND FALSE)`)
	}
	for _, column := range policy.exact {
		parts = append(parts, subjectExactPredicate(`subject_row.`+pgIdent(column)))
	}
	for _, column := range policy.contains {
		parts = append(parts, `EXISTS (
	SELECT 1
	  FROM unnest($3::text[]) AS subject_pattern(value)
 WHERE `+subjectContainsValue(policy, column)+` ~ subject_pattern.value
)`)
	}
	if policy.agentAddressMembers {
		parts = append(parts, `EXISTS (
 SELECT 1 FROM unnest(subject_row.agent_addresses) AS subject_address(value)
 WHERE subject_address.value = ANY($5::inet[]))`, `EXISTS (
 SELECT 1 FROM jsonb_array_elements(COALESCE(subject_row.snmp_interface_prefixes,'[]'::jsonb)) AS subject_prefix(value)
 WHERE lower(subject_prefix.value->>'prefix') = ANY($2::text[])
    OR (subject_prefix.value->>'prefix')::inet = ANY($5::inet[]))`, `EXISTS (
 SELECT 1 FROM jsonb_array_elements_text(COALESCE(subject_row.icmp_measurement->'responders','[]'::jsonb)) AS subject_responder(value)
 WHERE subject_responder.value::inet = ANY($5::inet[]))`, `EXISTS (
 SELECT 1 FROM jsonb_array_elements(COALESCE(subject_row.icmp_measurement->'network_errors','[]'::jsonb)) AS subject_error(value)
 WHERE (subject_error.value->>'responder')::inet = ANY($5::inet[]))`)
	}
	if policy.physicalInventoryMembers {
		parts = append(parts, `EXISTS (
 SELECT 1 FROM jsonb_array_elements(COALESCE(subject_row.snmp_physical_inventory->'components','[]'::jsonb)) AS component(value)
 CROSS JOIN LATERAL (VALUES (component.value->>'manufacturer'), (component.value->>'model'),
  (component.value->>'serial'), (component.value->>'hardware'), (component.value->>'firmware'),
  (component.value->>'software')) AS component_field(value)
 WHERE EXISTS (SELECT 1 FROM unnest($3::text[]) AS subject_pattern(value)
  WHERE component_field.value ~ subject_pattern.value))`)
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

func subjectContainsValue(policy subjectTablePolicy, column string) string {
	if policy.plane == "postgres:alert_evaluation_receipts" {
		switch column {
		case "seasonal_flow_scope":
			return seasonalFlowReceiptSubjectSQL()
		case "field_change_receipt":
			return fieldFlowReceiptSubjectSQL()
		case "ddos_receipt":
			return ddosFlowReceiptSubjectSQL()
		}
	}
	if policy.plane == "postgres:dashboard_views" && column == "definition" {
		// Match the first-class preparer, never structural source/context IDs
		// or an arbitrary raw JSON substring in an assessment configuration.
		return `COALESCE(subject_row.definition #>> '{client_report,assessment,preparer}','')`
	}
	value := `COALESCE(subject_row.` + pgIdent(column) + `::text, '')`
	if !policy.configuredTestReferences {
		return value
	}
	switch column {
	case "alias_value":
		// The typed outcome CHECK binds this alias to the configured test UUID.
		return `(CASE WHEN subject_row.alias_kind='configured_test_id' THEN '' ELSE ` + value + ` END)`
	case "configured_ref":
		// Path agents name their configured test here. Preserve free-text legacy
		// references and every other source kind's personal-data matching.
		return `(CASE WHEN subject_row.source_kind='path_agent'
 AND subject_row.configured_ref ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
 THEN '' ELSE ` + value + ` END)`
	default:
		return value
	}
}

func subjectTableMatchArgs(tenant string, aliases subjectAliasSet, policy subjectTablePolicy) []any {
	plain, network := aliases.exactSubjectValues()
	args := []any{tenant, plain, aliases.safeContainsPatterns(), network}
	if policy.agentAddressMembers {
		args = append(args, aliases.addresses)
	}
	return args
}

func subjectTableErasurePredicate(policy subjectTablePolicy) string {
	predicate := subjectTableMatchPredicate(policy)
	if policy.derivedReports {
		// A binary export cannot safely prove that an arbitrary erased source
		// subject is absent. Withdraw derived copies; preserve legacy matching.
		return "(" + predicate + " OR subject_row.source_capture IS NOT NULL)"
	}
	return predicate
}

// subjectTenantOwnedTables uses pg_catalog rather than information_schema so
// tables remain visible even when a migration accidentally omitted an app-role
// grant. A silo must have the same filtered tenant-table set as the public
// template: otherwise search_path could fall through to a pooled table while a
// silo-only table escaped the inventory. Drift fails before any deletion.
func subjectTenantOwnedTables(ctx context.Context, sc tenancy.Scope) ([]string, error) {
	var activeSchema string
	if err := sc.Q.QueryRow(ctx, `SELECT current_schema()`).Scan(&activeSchema); err != nil {
		return nil, fmt.Errorf("resolve active tenant schema: %w", err)
	}
	if strings.TrimSpace(activeSchema) == "" {
		return nil, fmt.Errorf("tenantlife: active tenant schema is empty")
	}

	active, err := subjectTenantOwnedTablesInSchema(ctx, sc, activeSchema)
	if err != nil {
		return nil, fmt.Errorf("inventory active tenant schema %q: %w", activeSchema, err)
	}
	if activeSchema == "public" {
		return active, nil
	}
	publicTemplate, err := subjectTenantOwnedTablesInSchema(ctx, sc, "public")
	if err != nil {
		return nil, fmt.Errorf("inventory public tenant-table template: %w", err)
	}
	if !equalStringSets(active, publicTemplate) {
		return nil, fmt.Errorf(
			"tenantlife: active tenant schema %q drifts from public tenant-table template (missing=%s extra=%s)",
			activeSchema,
			strings.Join(stringSetDifference(publicTemplate, active), ","),
			strings.Join(stringSetDifference(active, publicTemplate), ","),
		)
	}
	return active, nil
}

func subjectTenantOwnedTablesInSchema(
	ctx context.Context,
	sc tenancy.Scope,
	schema string,
) ([]string, error) {
	rows, err := sc.Q.Query(ctx, `
		SELECT DISTINCT c.relname
		  FROM pg_catalog.pg_class AS c
		  JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
		  JOIN pg_catalog.pg_attribute AS a ON a.attrelid = c.oid
		 WHERE n.nspname = $1
		   AND c.relkind IN ('r', 'p')
		   AND a.attname = 'tenant_id'
		   AND NOT a.attisdropped
		 ORDER BY c.relname`,
		schema)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			return nil, err
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return tenancy.FilterTenantOwned(tables), nil
}

func stringSetDifference(left, right []string) []string {
	present := make(map[string]struct{}, len(right))
	for _, value := range right {
		present[value] = struct{}{}
	}
	var difference []string
	for _, value := range left {
		if _, ok := present[value]; !ok {
			difference = append(difference, value)
		}
	}
	sort.Strings(difference)
	return difference
}

type subjectAliasSet struct {
	valuesByNormalized map[string]string
	addresses          []netip.Addr // only an explicitly typed original subject, never an identity alias
}

func newSubjectAliasSet(subject string) subjectAliasSet {
	aliases := subjectAliasSet{valuesByNormalized: map[string]string{}}
	aliases.add(subject)
	if address, err := netip.ParseAddr(strings.TrimSpace(subject)); err == nil && address.Zone() == "" {
		aliases.addresses = []netip.Addr{address.Unmap()}
	}
	return aliases
}

func (a *subjectAliasSet) add(value string) {
	value = strings.TrimSpace(value)
	normalized := strings.ToLower(value)
	if address, err := netip.ParseAddr(value); err == nil {
		// An IPv6 zone is part of the source identity and is case-sensitive.
		// Different valid spellings of the same address still share one alias.
		normalized = address.Unmap().String()
	}
	if normalized == "" {
		return
	}
	if _, exists := a.valuesByNormalized[normalized]; !exists {
		a.valuesByNormalized[normalized] = value
	}
}

func (a subjectAliasSet) values() []string {
	normalized := make([]string, 0, len(a.valuesByNormalized))
	for value := range a.valuesByNormalized {
		normalized = append(normalized, value)
	}
	sort.Strings(normalized)
	out := make([]string, 0, len(normalized))
	for _, value := range normalized {
		out = append(out, a.valuesByNormalized[value])
	}
	return out
}

func (a subjectAliasSet) normalizedValues() []string {
	unique := map[string]bool{}
	for _, value := range a.valuesByNormalized {
		unique[strings.ToLower(value)] = true
	}
	out := make([]string, 0, len(unique))
	for value := range unique {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func (a subjectAliasSet) safeContainsPatterns() []string {
	values := a.values()
	out := make([]string, 0, len(values))
	for _, value := range values {
		if pattern, ok := literalSubjectPattern(value); ok {
			out = append(out, pattern)
		}
	}
	return out
}

type capturedSubjectAliases struct {
	aliases     subjectAliasSet
	sessionIDs  []string
	mcpTokenIDs []string
}

type subjectIdentity struct {
	kind       string
	id         string
	email      string
	userName   string
	externalID string
	name       string
}

// captureSubjectAliases resolves a caller-supplied subject to stable directory
// aliases before deleting the primary identity row. This is what lets feedback,
// dashboards, shares, RBAC bindings, and other tables that store only the user
// UUID get erased when the request was made with an email (and vice versa).
func (e *Engine) captureSubjectAliases(
	ctx context.Context,
	sc tenancy.Scope,
	subject string,
) (capturedSubjectAliases, error) {
	aliases := newSubjectAliasSet(subject)
	captured := capturedSubjectAliases{aliases: aliases}
	normalizedSubject := strings.ToLower(strings.TrimSpace(subject))
	var identities []subjectIdentity

	exists, err := e.subjectTableExists(ctx, sc, "users")
	if err != nil {
		return captured, fmt.Errorf("discover users table: %w", err)
	}
	if !exists {
		return captured, fmt.Errorf("tenantlife: users table is missing from tenant schema")
	}
	rows, err := sc.Q.Query(ctx, `
		SELECT id::text, email, COALESCE(user_name, ''), COALESCE(external_id, '')
		  FROM users
		 WHERE lower(id::text) = $1
		    OR lower(email) = $1
		    OR lower(COALESCE(user_name, '')) = $1
		    OR lower(COALESCE(external_id, '')) = $1`,
		normalizedSubject)
	if err != nil {
		return captured, fmt.Errorf("capture user subject aliases: %w", err)
	}
	for rows.Next() {
		var id, email, userName, externalID string
		if err := rows.Scan(&id, &email, &userName, &externalID); err != nil {
			rows.Close()
			return captured, err
		}
		identities = append(identities, subjectIdentity{
			kind: "user", id: id, email: email, userName: userName, externalID: externalID,
		})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return captured, err
	}
	rows.Close()

	exists, err = e.subjectTableExists(ctx, sc, "service_accounts")
	if err != nil {
		return captured, fmt.Errorf("discover service_accounts table: %w", err)
	}
	if !exists {
		return captured, fmt.Errorf("tenantlife: service_accounts table is missing from tenant schema")
	}
	rows, err = sc.Q.Query(ctx, `
		SELECT id::text, name
		  FROM service_accounts
		 WHERE lower(id::text) = $1 OR lower(name) = $1`,
		normalizedSubject)
	if err != nil {
		return captured, fmt.Errorf("capture service-account subject aliases: %w", err)
	}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return captured, err
		}
		identities = append(identities, subjectIdentity{kind: "service_account", id: id, name: name})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return captured, err
	}
	rows.Close()

	if len(identities) > 1 {
		return captured, fmt.Errorf(
			"tenantlife: subject identifier is ambiguous across %d directory identities; use an exact UUID",
			len(identities),
		)
	}
	if len(identities) == 0 && !isSafeContainsIdentifier(subject) {
		return captured, fmt.Errorf(
			"tenantlife: subject does not resolve to one exact identity and is not an unambiguous email, UUID, IP address, or URI",
		)
	}
	if len(identities) == 1 {
		identity := identities[0]
		aliases.add(identity.id)
		if identity.kind == "user" {
			aliases.add(identity.email)
			aliases.add(identity.userName)
			aliases.add(identity.externalID)
		} else {
			aliases.add(identity.name)
		}
	}

	// Locator rows added for silo-safe pre-tenant authentication reference a
	// credential UUID, not the owning user UUID. Capture those credential IDs
	// while the detailed session/token rows still exist.
	for _, credentialTable := range []struct {
		name string
		sql  string
		dst  *[]string
	}{
		{
			name: "sessions",
			sql: `SELECT id::text FROM sessions
			       WHERE lower(id::text) = ANY($1::text[])
			          OR lower(user_id::text) = ANY($1::text[])
			          OR lower(email) = ANY($1::text[])`,
			dst: &captured.sessionIDs,
		},
		{
			name: "mcp_tokens",
			sql: `SELECT id::text FROM mcp_tokens
			       WHERE lower(id::text) = ANY($1::text[])
			          OR lower(user_id::text) = ANY($1::text[])`,
			dst: &captured.mcpTokenIDs,
		},
	} {
		exists, err = e.subjectTableExists(ctx, sc, credentialTable.name)
		if err != nil {
			return captured, fmt.Errorf("discover %s table: %w", credentialTable.name, err)
		}
		if !exists {
			return captured, fmt.Errorf("tenantlife: %s table is missing from tenant schema", credentialTable.name)
		}
		rows, err = sc.Q.Query(ctx, credentialTable.sql, aliases.normalizedValues())
		if err != nil {
			return captured, fmt.Errorf("capture %s subject aliases: %w", credentialTable.name, err)
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return captured, err
			}
			*credentialTable.dst = append(*credentialTable.dst, id)
			aliases.add(id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return captured, err
		}
		rows.Close()
	}
	sort.Strings(captured.sessionIDs)
	sort.Strings(captured.mcpTokenIDs)
	captured.aliases = aliases
	return captured, nil
}

func isSafeContainsIdentifier(value string) bool {
	value = strings.TrimSpace(value)
	if strings.IndexFunc(value, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}) >= 0 {
		return false
	}
	// A parsed address is unambiguous even when its valid spelling is
	// shorter than an opaque directory alias (for example ::1 or 1.1.1.1).
	if _, err := netip.ParseAddr(value); err == nil {
		return true
	}
	if len(value) < 8 {
		return false
	}
	if isUUIDString(value) {
		return true
	}
	if strings.Contains(value, "@") {
		return true
	}
	return strings.Contains(value, "://")
}

func isUUIDString(value string) bool {
	if len(value) != 36 ||
		value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	_, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	return err == nil
}

func equalStringSets(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	left := append([]string(nil), a...)
	right := append([]string(nil), b...)
	sort.Strings(left)
	sort.Strings(right)
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// literalILikeContainsPattern builds a case-insensitive substring pattern while
// keeping caller-controlled LIKE metacharacters literal. The SQL comparisons
// declare "!" as their ESCAPE character, so escape it before "%" and "_".
func literalILikeContainsPattern(value string) string {
	escaped := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(value)
	return "%" + escaped + "%"
}

func tableExists(ctx context.Context, sc tenancy.Scope, table string) (bool, error) {
	var ok bool
	if err := sc.Q.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&ok); err != nil {
		return false, err
	}
	return ok, nil
}

func (r SubjectErasureReport) hash() string {
	cp := r
	cp.ReportSHA256 = ""
	b, _ := json.Marshal(cp)
	return hex.EncodeToString(crypto.Hash(b))
}

// filterJSONLLines keeps only the rows of a tenant JSONL export whose values
// EXACTLY equal the subject (TEN-05). The previous whole-line substring match
// over-matched — subject "10.0.0.1" also kept rows mentioning "10.0.0.10" or
// "110.0.0.1". Each row is parsed and its top-level STRING values are compared
// for exact (case-insensitive) equality; a numeric column or a longer string
// that merely contains the subject never matches, so a flow row is exported
// only when one of its identity fields is exactly the subject. The tenant
// boundary is already applied upstream (ExportTenant is tenant-scoped); this
// only narrows that tenant's rows to the subject (docs/guardrails.md G7-1).
func filterJSONLLines(w io.Writer, b []byte, subject string) int64 {
	subject = strings.ToLower(strings.TrimSpace(subject))
	if subject == "" {
		return 0
	}
	var n int64
	for _, line := range bytes.Split(b, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var row map[string]json.RawMessage
		if err := json.Unmarshal(line, &row); err != nil {
			continue // a non-object line carries no subject-bearing field
		}
		if !rowHasExactSubjectValue(row, subject) {
			continue
		}
		_, _ = w.Write(line)
		_, _ = w.Write([]byte{'\n'})
		n++
	}
	return n
}

// rowHasExactSubjectValue reports whether any top-level string column of row is
// exactly the (already lower-cased) subject. Only string columns can carry a
// subject identifier, so numbers/objects are skipped rather than coerced.
func rowHasExactSubjectValue(row map[string]json.RawMessage, subject string) bool {
	for _, raw := range row {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			continue
		}
		if strings.ToLower(value) == subject {
			return true
		}
	}
	return false
}
