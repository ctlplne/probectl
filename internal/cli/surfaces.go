// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"net/http"
	"strings"
)

type apiOp struct {
	// ExactJSON preserves integer tokens on structured Explorer requests/results.
	ExactJSON        bool
	AllowJSONArray   bool
	MaxBodyBytes     int64
	VerifiedDownload bool
	Method           string
	Path             string
	ArgName          string
	Description      string
	BrandRevision    bool
	// Sends is the body of a command that always says the same, so that nobody has to write it.
	Sends string
	// SensitiveBody marks credential-bearing requests whose JSON must never be
	// supplied through --body (and therefore exposed in argv / shell history).
	// These operations accept only --body-file, with "-" meaning stdin.
	SensitiveBody bool
	// Columns (DPR-040) names the item keys the human table shows, in order,
	// for collections whose items are not id/name/status objects (audit
	// events, for one). Empty keeps the generic ID/NAME/STATUS/SUMMARY table.
	Columns []string
	// VerdictField (DPR-272) names a boolean response field whose false value is
	// a FINDING rather than a transport error. Such a handler answers 200 on
	// purpose — the request succeeded and the answer is bad — but a CLI's
	// contract is its exit status, and `probectl audit verify` exiting 0 while
	// printing "audit chain broken at seq 2" tells every cron job and monitoring
	// check that a compromised audit log is fine.
	VerdictField string
	// SessionAuth marks a route that requires a current tenant user session.
	// The server checks additional authority such as MFA for break-glass
	// consent (AUD-13). The CLI reads the cookie from an owner-only
	// --session-cookie-file (env PROBECTL_SESSION_COOKIE_FILE) and refuses to
	// send the request without one.
	SessionAuth bool
	// BodyPairs names repeatable k=v flags that fill an object field of the
	// JSON request body: flag name -> body field. `rollout create --executable
	// linux/amd64=sha256:...` sets body.executables["linux/amd64"], so an
	// operator pastes a checksum line's values instead of hand-editing JSON.
	BodyPairs map[string]string
}

// auditColumns is the table shape of an audit event (tenant or provider stream).
var auditColumns = []string{"seq", "created_at", "actor", "action", "target"}

// resultColumns is what an operator reads from a synthetic result: what ran,
// where, on which agent, whether it passed, how long it took and why it failed.
var resultColumns = []string{"type", "target", "agent_id", "success", "duration_ms", "error", "observed_at"}

// argNames splits ArgName into the ordered positional path parameters.
func (op apiOp) argNames() []string {
	if op.ArgName == "" {
		return nil
	}
	var out []string
	for _, n := range strings.Split(op.ArgName, ",") {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, n)
		}
	}
	return out
}

type surfaceCommand struct {
	Name    string
	Summary string
	Ops     map[string]apiOp
}

type cliCoverage struct {
	Method  string
	Path    string
	Command string
	Reason  string
}

var surfaceCommands = map[string]surfaceCommand{
	"capacity": {Name: "capacity", Summary: "counter-backed capacity forecasts", Ops: map[string]apiOp{
		"sla-claim": {Method: http.MethodPost, Path: "/v1/flows/capacity/sla-claims", ExactJSON: true, MaxBodyBytes: 64 << 20, Description: "group complete recorded monthly SLA selections by carrier, currency and billing calendar; --body-file supplies selections of agreement_id, version and at; no submission or payment"},
		"forecast":  {Method: http.MethodPost, Path: "/v1/flows/capacity/forecast", ExactJSON: true, MaxBodyBytes: 64 << 20, Description: "read-only current interface/circuit forecast; --body-file supplies target, complete from/to/until, direction, exact capacity_bps, maximum_poll_gap and physical_bounds; no financial grant required"},
	}},
	"capacity-agreements": {Name: "capacity-agreements", Summary: "tenant financial terms and immutable capacity agreement revisions", Ops: map[string]apiOp{
		"sla":       {Method: http.MethodPost, Path: "/v1/flows/capacity/agreements/{id}/sla", ArgName: "id", ExactJSON: true, MaxBodyBytes: 64 << 20, Description: "calculate monthly recorded SLA against complete original probe populations; --body-file supplies exact version and at; financial terms grant no telemetry access"},
		"list":      {Method: http.MethodGet, Path: "/v1/flows/capacity/agreements", Columns: []string{"id", "current_version", "target_present", "created_at", "updated_at"}, ExactJSON: true, Description: "page current financial terms with --query after=... --query limit=...; requires flow.agreements.read"},
		"get":       {Method: http.MethodGet, Path: "/v1/flows/capacity/agreements/{id}", ArgName: "id", ExactJSON: true, Description: "read current terms, or choose --query version=... or --query at=RFC3339"},
		"create":    {Method: http.MethodPost, Path: "/v1/flows/capacity/agreements", ExactJSON: true, MaxBodyBytes: 64 << 20, Description: "record complete operator terms with --body-file; requires financial read and write permissions"},
		"update":    {Method: http.MethodPut, Path: "/v1/flows/capacity/agreements/{id}", ArgName: "id", ExactJSON: true, MaxBodyBytes: 64 << 20, Description: "append immutable terms with the observed exact version and complete definition in --body-file"},
		"delete":    {Method: http.MethodDelete, Path: "/v1/flows/capacity/agreements/{id}", ArgName: "id", ExactJSON: true, Description: "delete only the observed head with --query version=..."},
		"revisions": {Method: http.MethodGet, Path: "/v1/flows/capacity/agreements/{id}/revisions", Columns: []string{"id", "version", "target_present", "recorded_at"}, ArgName: "id", ExactJSON: true, Description: "page immutable recording order with --query after=... --query limit=..."},
		"check":     {Method: http.MethodPost, Path: "/v1/flows/capacity/agreements/{id}/check", ArgName: "id", ExactJSON: true, MaxBodyBytes: 64 << 20, Description: "read-only complete billing-period check from exact original counters; --body-file records version, at, maximum_poll_gap and complete physical_bounds; requires financial and current source-read permissions"},
	}},
	"routing-transfer": {Name: "routing-transfer", Summary: "owned upstream transfer estimates", Ops: map[string]apiOp{
		"estimate": {Method: http.MethodPost, Path: "/v1/flows/routing-transfer-estimate", ExactJSON: true, MaxBodyBytes: 64 << 20, Description: "read-only exact-prefix handoff comparison; --body-file supplies the routing context, destination prefix, proposed local preference, billing window, current agreements and owned egress interfaces, with optional paired probes and thresholds"},
		"dry-run":  {Method: http.MethodPost, Path: "/v1/remediation/routing-transfer-dry-run", ExactJSON: true, MaxBodyBytes: 64 << 20, Description: "render FRRouting policy and rollback from a current owned archive; --body-file supplies archive_id and the estimate request"},
		"propose":  {Method: http.MethodPost, Path: "/v1/remediation/routing-transfer-reviews", SessionAuth: true, ExactJSON: true, MaxBodyBytes: 64 << 20, Description: "propose the exact routing transfer and operator peak limit using an interactive session"},
		"review":   {Method: http.MethodGet, Path: "/v1/remediation/routing-transfer-reviews/{id}", ArgName: "id", ExactJSON: true, Description: "read the current exact routing transfer review"},
		"approve":  {Method: http.MethodPost, Path: "/v1/remediation/routing-transfer-reviews/{id}/approve", ArgName: "id", SessionAuth: true, ExactJSON: true, Description: "record the displayed routing transfer review as a distinct interactive reviewer"},
		"rollback": {Method: http.MethodGet, Path: "/v1/remediation/routing-transfer-reviews/{id}/rollback", ArgName: "id", ExactJSON: true, Description: "read the exact approved rollback and expiry or withdrawal status"},
		"withdraw": {Method: http.MethodPost, Path: "/v1/remediation/routing-transfer-reviews/{id}/withdraw", ArgName: "id", SessionAuth: true, ExactJSON: true, Description: "record an audited withdrawal request with the approved review_fingerprint in --body-file"},
	}},
	"peering": {Name: "peering", Summary: "hypothetical observed-route peering estimates", Ops: map[string]apiOp{
		"estimate": {Method: http.MethodPost, Path: "/v1/flows/peering-estimate", ExactJSON: true, Description: "read-only estimate over an owned IX interface; --body-file supplies context_id, interface_id, peer_asn, exact decimal ix_id/ix_lan_id, inbound/outbound direction and optional range/bucket/dataseries; unknown volumes and observed gaps remain explicit"},
	}},
	"routing-bindings": {Name: "routing-bindings", Summary: "current tenant router-local selected-RIB bindings", Ops: map[string]apiOp{
		"read":    {Method: http.MethodGet, Path: "/v1/entity-contexts/{context_id}/bgp-routing-bindings", ArgName: "context_id", ExactJSON: true, Description: "read complete configuration; use --query collector_agent_id=... --query source_ref=..."},
		"replace": {Method: http.MethodPut, Path: "/v1/entity-contexts/{context_id}/bgp-routing-bindings", ArgName: "context_id", ExactJSON: true, MaxBodyBytes: 64 << 20, Description: "replace complete bindings with exact expected_epoch; use --body-file - for stdin"},
	}},
	"interface-roles": {Name: "interface-roles", Summary: "current interface roles, context policy and persistent overrides", Ops: map[string]apiOp{
		"explain":        {Method: http.MethodGet, Path: "/v1/entity-contexts/{context_id}/interfaces/{id}/role", ArgName: "context_id,id", ExactJSON: true, Description: "explain the current role and contributing sources; requires entities.read, metrics.read and events.read"},
		"policy":         {Method: http.MethodGet, Path: "/v1/entity-contexts/{context_id}/interface-role-policy", ArgName: "context_id", ExactJSON: true},
		"set-policy":     {Method: http.MethodPut, Path: "/v1/entity-contexts/{context_id}/interface-role-policy", ArgName: "context_id", ExactJSON: true, MaxBodyBytes: 64 << 20, Description: "replace the complete policy with expected_id and exact decimal expected_revision; use --body-file - for stdin"},
		"override":       {Method: http.MethodGet, Path: "/v1/entity-contexts/{context_id}/interfaces/{id}/role-override", ArgName: "context_id,id", ExactJSON: true},
		"set-override":   {Method: http.MethodPut, Path: "/v1/entity-contexts/{context_id}/interfaces/{id}/role-override", ArgName: "context_id,id", ExactJSON: true},
		"reset-override": {Method: http.MethodDelete, Path: "/v1/entity-contexts/{context_id}/interfaces/{id}/role-override", ArgName: "context_id,id", ExactJSON: true, Description: "reset only the expected incarnation/revision with confirmed:true"},
	}},

	"a2a": {Name: "a2a", Summary: "A2A session bridge", Ops: map[string]apiOp{
		"create-session": {Method: http.MethodPost, Path: "/v1/a2a/sessions", Description: "create an A2A bridge session"},
		"start-mesh":     {Method: http.MethodPost, Path: "/v1/a2a/mesh", Description: "start a tenant A2A site mesh"},
		"mesh-status":    {Method: http.MethodGet, Path: "/v1/a2a/mesh", Description: "read current A2A site edges, optionally with --query session_id=..."},
	}},
	"abac": {Name: "abac", Summary: "ABAC policies", Ops: map[string]apiOp{
		"list":   {Method: http.MethodGet, Path: "/v1/abac/policies", Columns: []string{"id", "name", "effect", "permission", "priority", "enabled"}},
		"create": {Method: http.MethodPost, Path: "/v1/abac/policies"},
		"delete": {Method: http.MethodDelete, Path: "/v1/abac/policies/{id}", ArgName: "id"},
	}},
	"api-tokens": {Name: "api-tokens", Summary: "API bearer tokens", Ops: map[string]apiOp{
		"create": {Method: http.MethodPost, Path: "/v1/api-tokens", Description: "mint an API token (returned once): name, expires_in_hours (<=8760), optional scopes (e.g. [\"read\"])"},
		"list":   {Method: http.MethodGet, Path: "/v1/api-tokens", Columns: []string{"id", "name", "user_id", "scopes", "created_at", "last_used_at", "expires_at", "revoked_at"}, Description: "list the tenant's API tokens (metadata only; never the secret)"},
		"revoke": {Method: http.MethodDelete, Path: "/v1/api-tokens/{id}", ArgName: "id", Description: "revoke one API token by id, leaving the user's others working"},
	}},
	"ai": {Name: "ai", Summary: "AI/RCA and authoring", Ops: map[string]apiOp{
		"ask":         {Method: http.MethodPost, Path: "/v1/ai/ask", Description: "ask in plain words: ai ask \"What is wrong right now?\"; add --handoff for a deterministic local Markdown investigation receipt"},
		"author":      {Method: http.MethodPost, Path: "/v1/ai/author"},
		"discover":    {Method: http.MethodPost, Path: "/v1/ai/discover", Description: "propose tests for uncovered incident targets and the flow, service-map and resolver-name sources you may read; never creates tests"},
		"feedback":    {Method: http.MethodPost, Path: "/v1/ai/feedback"},
		"consent":     {Method: http.MethodGet, Path: "/v1/ai/consent", Description: "show whether a remote AI model or an MCP client may receive this tenant's data; off until a tenant admin allows it"},
		"set-consent": {Method: http.MethodPut, Path: "/v1/ai/consent", Description: `allow it with --body '{"ai_remote_egress":true}', stop it with false; audited`},
	}},
	"alert": {Name: "alert", Summary: "alert rules and active alerts", Ops: map[string]apiOp{
		"list":                     {Method: http.MethodGet, Path: "/v1/alerts", Columns: []string{"id", "name", "type", "metric", "comparison", "threshold", "severity", "enabled"}},
		"create":                   {Method: http.MethodPost, Path: "/v1/alerts"},
		"get":                      {Method: http.MethodGet, Path: "/v1/alerts/{id}", ArgName: "id"},
		"update":                   {Method: http.MethodPut, Path: "/v1/alerts/{id}", ArgName: "id"},
		"delete":                   {Method: http.MethodDelete, Path: "/v1/alerts/{id}", ArgName: "id"},
		"evaluations":              {Method: http.MethodGet, Path: "/v1/alerts/{id}/evaluations", Columns: []string{"observed_at", "state", "observed_value", "breach_count", "required_breaches", "reason"}, ArgName: "id", Description: "show bounded tenant-scoped evaluation receipts"},
		"query-group":              {Method: http.MethodGet, Path: "/v1/alerts/rules/{id}/query-group", ArgName: "id", ExactJSON: true, Description: "inspect a current group under your source grants with --query group=HANDLE; does not change the alert baseline or schedule"},
		"field-receipt":            {Method: http.MethodGet, Path: "/v1/alerts/rules/{id}/field-receipt", ArgName: "id", ExactJSON: true, Description: "read original field alert observations with --query fingerprint=HANDLE"},
		"ddos-receipt":             {Method: http.MethodGet, Path: "/v1/alerts/rules/{id}/ddos-receipt", ArgName: "id", ExactJSON: true, Description: "read both original traffic assessment observations with --query fingerprint=HANDLE"},
		"query-source":             {Method: http.MethodGet, Path: "/v1/alerts/rules/{id}/query-source", ArgName: "id", ExactJSON: true, Description: "read an exact saved-query alert source under current flow grants"},
		"query-source-set":         {Method: http.MethodPut, Path: "/v1/alerts/rules/{id}/query-source", ArgName: "id", ExactJSON: true, MaxBodyBytes: 2 << 20, Description: "bind a saved Explorer revision and exact grouped condition after complete cost admission"},
		"query-source-clear":       {Method: http.MethodDelete, Path: "/v1/alerts/rules/{id}/query-source", ArgName: "id", ExactJSON: true, Description: "clear source and baseline and disable the rule"},
		"path-health-source":       {Method: http.MethodGet, Path: "/v1/alerts/rules/{id}/path-health-source", ArgName: "id", ExactJSON: true, Description: "inspect a current owned path-error source under your source grants"},
		"path-health-source-set":   {Method: http.MethodPut, Path: "/v1/alerts/rules/{id}/path-health-source", ArgName: "id", ExactJSON: true, Description: "bind a current owned test, canonical interface and original error counter"},
		"path-health-source-clear": {Method: http.MethodDelete, Path: "/v1/alerts/rules/{id}/path-health-source", ArgName: "id", ExactJSON: true, Description: "clear the path-error source and disable the rule"},
		"seasonal-source":          {Method: http.MethodGet, Path: "/v1/alerts/rules/{id}/seasonal-source", ArgName: "id", ExactJSON: true, Description: "inspect the current weekly seasonal baseline"},
		"seasonal-source-set":      {Method: http.MethodPut, Path: "/v1/alerts/rules/{id}/seasonal-source", ArgName: "id", ExactJSON: true, MaxBodyBytes: 2 << 20, Description: "select a timezone, holiday calendar and minimum observed change"},
		"seasonal-source-clear":    {Method: http.MethodDelete, Path: "/v1/alerts/rules/{id}/seasonal-source", ArgName: "id", ExactJSON: true, Description: "clear the seasonal source and disable the rule"},
		"dependency-policy":        {Method: http.MethodGet, Path: "/v1/alerts/rules/{id}/dependency-policy", ArgName: "id", ExactJSON: true, Description: "read current notification dependency configuration under your source grants"},
		"dependency-policy-set":    {Method: http.MethodPut, Path: "/v1/alerts/rules/{id}/dependency-policy", ArgName: "id", ExactJSON: true, MaxBodyBytes: 64 << 20, Description: "configure an owned context, source freshness and optional complete directed canonical graph; collection and detection are preserved"},
		"dependency-policy-clear":  {Method: http.MethodDelete, Path: "/v1/alerts/rules/{id}/dependency-policy", ArgName: "id", ExactJSON: true, Description: "clear notification dependency configuration without disabling detection"},
		"tag-filter":               {Method: http.MethodGet, Path: "/v1/alerts/rules/{id}/tag-filter", ArgName: "id", ExactJSON: true, Description: "read current alert metadata selection under current source grants"},
		"tag-filter-set":           {Method: http.MethodPut, Path: "/v1/alerts/rules/{id}/tag-filter", ArgName: "id", ExactJSON: true, MaxBodyBytes: 2 << 20, Description: "set a current owned test tag filter from a complete structured body"},
		"tag-filter-clear":         {Method: http.MethodDelete, Path: "/v1/alerts/rules/{id}/tag-filter", ArgName: "id", Description: "explicitly clear metadata selection, preserving other rule settings"},
		"active":                   {Method: http.MethodGet, Path: "/v1/alerts/active", Columns: []string{"rule_name", "severity", "sentence", "measured_by", "since"}},
		"workflow":                 {Method: http.MethodGet, Path: "/v1/alerts/active/{fingerprint}/workflow", ArgName: "fingerprint", Description: "show durable alert actions, incident context, and delivery receipts"},
		"ack":                      {Method: http.MethodPost, Path: "/v1/alerts/active/ack"},
		"silence":                  {Method: http.MethodPost, Path: "/v1/alerts/active/silence"},
		"maintenance":              {Method: http.MethodGet, Path: "/v1/alerts/maintenance", Columns: []string{"id", "name", "starts_at", "ends_at", "recurrence", "reason"}},
		"maintenance-upsert":       {Method: http.MethodPost, Path: "/v1/alerts/maintenance"},
		"maintenance-preview":      {Method: http.MethodPost, Path: "/v1/alerts/maintenance/preview"},
		"maintenance-delete":       {Method: http.MethodDelete, Path: "/v1/alerts/maintenance/{id}", ArgName: "id"},
		"test-channel":             {Method: http.MethodPost, Path: "/v1/alerts/test-channel", Description: "send a tenant-scoped test alert through one channel"},
	}},
	"audit": {Name: "audit", Summary: "audit log and verification", Ops: map[string]apiOp{
		"list":   {Method: http.MethodGet, Path: "/v1/audit", Columns: auditColumns, Description: "page the tenant's audit trail, oldest first; --query order=desc for newest first, after=/before= cursors, actor=/action=/target= filters, reads=false to leave out who only looked, limit="},
		"reveal": {Method: http.MethodPost, Path: "/v1/audit/ir/{event_ref}/reveal", ArgName: "event_ref", Description: "reveal one encrypted IR attribution with a reason read from stdin or an owner-only file"},
		"verify": {Method: http.MethodGet, Path: "/v1/audit/verify", VerdictField: "ok"},
	}},
	"onboarding": {Name: "onboarding", Summary: "first-run setup progress", Ops: map[string]apiOp{
		"progress": {Method: http.MethodGet, Path: "/v1/onboarding/progress", Description: "show first-run checklist progress"},
	}},
	"bgp": {Name: "bgp", Summary: "BGP/routing events", Ops: map[string]apiOp{
		"events":            {Method: http.MethodGet, Path: "/v1/bgp/events", Description: "list tenant BGP/routing events"},
		"setup":             {Method: http.MethodPost, Path: "/v1/collectors/register", Description: "register a tenant BGP source/collector"},
		"routers":           {Method: http.MethodGet, Path: "/v1/bgp/routers", Columns: []string{"id", "name", "connected_at", "lost_at", "agent", "neighbors(address,asn,prefixes,down_reason)"}, Description: "your own routers that tell their routes to an agent beside them"},
		"router-remove":     {Method: http.MethodDelete, Path: "/v1/bgp/routers/{id}", ArgName: "id", Description: "forget a router that is no more"},
		"routes":            {Method: http.MethodGet, Path: "/v1/bgp/routes", Columns: []string{"prefix", "router", "neighbor", "origin", "path", "since", "used", "rpki"}, Description: "what your own routers know about a network (--query network=192.0.2.0/24), or which of their routes break the signed origins (--query rpki=invalid)"},
		"visibility-list":   {Method: http.MethodGet, Path: "/v1/bgp/visibility", Columns: []string{"id", "prefix", "origins", "findings", "alert_on_origin", "alert_on_rpki_invalid", "alert_on_partial", "alert_on_loss", "alert_on_path"}, Description: "the watched prefixes, who announces each and what is wrong"},
		"visibility":        {Method: http.MethodGet, Path: "/v1/bgp/visibility/{id}", Columns: []string{"observed_at", "collector", "availability", "minimum_peer_routes", "counts"}, ArgName: "id", ExactJSON: true, Description: "read one monitored prefix's collector history"},
		"session-history":   {Method: http.MethodGet, Path: "/v1/bgp/sessions/{router_id}", Columns: []string{"observed_at", "kind", "sequence", "connection_id", "coverage_gap"}, ArgName: "router_id", ExactJSON: true, Description: "read authenticated router BMP session history"},
		"path-history":      {Method: http.MethodGet, Path: "/v1/bgp/visibility/{id}/paths", Columns: []string{"id", "observed_at", "kind", "vantage", "operation"}, ArgName: "id", ExactJSON: true, Description: "read monitored AS paths by vantage and original time"},
		"rpki-posture":      {Method: http.MethodGet, Path: "/v1/bgp/visibility/{id}/rpki-posture", ArgName: "id", ExactJSON: true, Description: "read RPKI posture for an owned monitored prefix with --query context_id=,prefix_id=,intended_asn="},
		"visibility-set":    {Method: http.MethodPut, Path: "/v1/bgp/visibility", ExactJSON: true, MaxBodyBytes: 4096, Description: "watch an exact prefix and choose what to report about it (--body '{\"prefix\":\"192.0.2.0/24\",\"minimum_visible_basis_points\":9500,\"expected_origins\":[64500],\"alert_on_origin\":true,\"alert_on_rpki_invalid\":true,\"alert_on_loss\":true,\"alert_on_path\":true}')"},
		"visibility-remove": {Method: http.MethodDelete, Path: "/v1/bgp/visibility/{id}", ArgName: "id", Description: "remove one monitor and its visibility history"},
	}},
	"carbon": {Name: "carbon", Summary: "carbon and energy estimates", Ops: map[string]apiOp{
		"summary": {Method: http.MethodGet, Path: "/v1/carbon"},
	}},
	"billing": {Name: "billing", Summary: "provider usage, billing export, and quotas", Ops: map[string]apiOp{
		"usage":      {Method: http.MethodGet, Path: "/provider/v1/usage"},
		"export":     {Method: http.MethodGet, Path: "/provider/v1/usage/export"},
		"quotas":     {Method: http.MethodGet, Path: "/provider/v1/tenants/{id}/quotas", ArgName: "id"},
		"set-quotas": {Method: http.MethodPut, Path: "/provider/v1/tenants/{id}/quotas", ArgName: "id"},
	}},
	"device": {Name: "device", Summary: "device inventory and telemetry", Ops: map[string]apiOp{
		"list":                     {Method: http.MethodGet, Path: "/v1/devices", Columns: []string{"id", "name", "address", "first_seen", "last_seen"}},
		"metrics":                  {Method: http.MethodGet, Path: "/v1/device/metrics", Description: "latest tenant device metric summaries"},
		"outlook":                  {Method: http.MethodGet, Path: "/v1/device/interface-outlook", Columns: []string{"device_name", "device", "if_name", "state", "busy_percent", "percent_per_week", "reaches_at"}, Description: "which interfaces fill up, and when; --query threshold=80 (percent of the interface's speed)"},
		"neighbors":                {Method: http.MethodGet, Path: "/v1/device/neighbors", Columns: []string{"local_device_name", "local_port_id", "remote_device_name", "remote_port_id", "protocol", "freshness", "observed_at"}, Description: "list bounded tenant LLDP/CDP physical adjacency evidence"},
		"outcomes":                 {Method: http.MethodGet, Path: "/v1/device/collection-outcomes", Description: "list bounded per-target LLDP/CDP collection outcome receipts"},
		"conflicts":                {Method: http.MethodGet, Path: "/v1/device/identity-conflicts", Columns: []string{"kind", "subject", "claims", "status", "confidence", "last_seen"}, Description: "list bounded read-only cross-source device identity conflicts"},
		"syslog":                   {Method: http.MethodGet, Path: "/v1/device/syslog", Columns: []string{"observed_at", "device", "severity_text", "app_name", "message"}, Description: "list bounded tenant device syslog events"},
		"physical-inventory":       {Method: http.MethodGet, Path: "/v1/device/physical-inventory", Columns: []string{"index", "class", "manufacturer", "model", "serial", "firmware"}, Description: "read original physical components for an owned device source using context_id, device_entity_id, agent_id and source_ref"},
		"syslog-patterns":          {Method: http.MethodGet, Path: "/v1/device/syslog/patterns", Description: "list exact tenant device syslog pattern counts"},
		"traps":                    {Method: http.MethodGet, Path: "/v1/device/traps", Columns: []string{"observed_at", "device_address", "severity", "trap_name", "kind"}, Description: "list the tenant's stored, authenticated SNMP traps; --query device=, since=, until= (RFC 3339), limit= (<=500)"},
		"ingest-syslog":            {Method: http.MethodPost, Path: "/v1/device/syslog", Description: "ingest one authenticated device syslog event"},
		"configs":                  {Method: http.MethodGet, Path: "/v1/device/configs", Columns: []string{"id", "device", "version", "drifted", "observed_at"}, Description: "list bounded tenant device config versions"},
		"archive-config":           {Method: http.MethodPost, Path: "/v1/device/configs", Description: "archive one redacted device config version"},
		"config-policy":            {Method: http.MethodGet, Path: "/v1/device/config-policy", Description: "read the active policy for an owned device context and source"},
		"set-config-policy":        {Method: http.MethodPut, Path: "/v1/device/config-policy", Description: "publish an immutable policy with the expected current revision"},
		"config-policy-evaluation": {Method: http.MethodGet, Path: "/v1/device/configs/{id}/policy-evaluation", ArgName: "id", Description: "read the retained policy evaluation for an exact archive ID"},
	}},
	"ebpf": {Name: "ebpf", Summary: "eBPF host/L7 service map", Ops: map[string]apiOp{
		"service-map":   {Method: http.MethodGet, Path: "/v1/ebpf/service-map", Description: "list tenant eBPF service edges"},
		"l7-policy":     {Method: http.MethodGet, Path: "/v1/ebpf/l7-capture-policy", Description: "read the tenant's L7 capture redaction floor (core)"},
		"set-l7-policy": {Method: http.MethodPut, Path: "/v1/ebpf/l7-capture-policy", Description: "set the tenant's L7 capture redaction floor: metadata (default), length, or the audited opt-ins headers/full (refused under regulated); body {\"redaction\":\"headers\"}"},
	}},
	"entities": {Name: "entities", Summary: "tenant and routing-context entity identity", Ops: map[string]apiOp{
		"contexts-create": {Method: http.MethodPost, Path: "/v1/entity-contexts",
			Description: "entities contexts-create --body '{\"site_label\":\"West DC\",\"vrf_label\":\"Customer A\"}'"},
		"contexts-list": {Method: http.MethodGet, Path: "/v1/entity-contexts", Columns: []string{"context_id", "site_label", "vrf_label", "created_at"},
			Description: "entities contexts-list; bounded tenant page with optional limit and cursor"},
		"create": {Method: http.MethodPost, Path: "/v1/entities",
			Description: "create an operator-managed canonical entity with context_id, kind, label and optional prefix-only network_prefix"},
		"network-set": {Method: http.MethodPut, Path: "/v1/entities/{id}/network-prefix", ArgName: "id",
			Description: "set or clear an explicit prefix network without changing its ID; body with context_id and network_prefix (empty clears)"},
		"list": {Method: http.MethodGet, Path: "/v1/entities", Columns: []string{"id", "kind", "label", "scope", "updated_at"},
			Description: "list a bounded page; requires --query context_id=<routing-context UUID>, optional limit and cursor"},
		"get": {Method: http.MethodGet, Path: "/v1/entities/{id}", ArgName: "id",
			Description: "get a canonical entity; requires --query context_id=<routing-context UUID>"},
		"evidence": {Method: http.MethodGet, Path: "/v1/entities/{id}/evidence", Columns: []string{"id", "source", "source_ref", "alias", "current", "observed_at"}, ArgName: "id",
			Description: "page original and current evidence; requires --query context_id=<UUID>, optional limit and cursor"},
		"resolver-dns-coverage": {Method: http.MethodGet, Path: "/v1/entities/{id}/resolver-dns-coverage", ArgName: "id", ExactJSON: true,
			Description: "read captured response counters for an exact current resolver source"},
		"links": {Method: http.MethodGet, Path: "/v1/entities/{id}/links", Columns: []string{"id", "from_entity_id", "to_entity_id", "kind", "observed_at"}, ArgName: "id",
			Description: "page typed evidence-backed links; requires --query context_id=<UUID>, optional limit and cursor"},
		"resolve": {Method: http.MethodGet, Path: "/v1/entities/resolve",
			Description: "resolve a typed alias; requires --query context_id=<UUID> --query kind=<alias kind> --query value=<alias>"},
		"sources-assign": {Method: http.MethodPut, Path: "/v1/entity-source-contexts",
			Description: "entities sources-assign --body with agent_id, source_kind, source_ref, context_id and optional anchor_entity_id"},
		"kubernetes-source-assign": {Method: http.MethodPost, Path: "/v1/entity-contexts/{context_id}/kubernetes-inventory-sources", ArgName: "context_id", ExactJSON: true,
			Description: "assign a namespaced inventory collector from cluster_id, namespace, agent_id and optional flow_clock_error_ms"},
		"kubernetes-source-revoke": {Method: http.MethodDelete, Path: "/v1/entity-contexts/{context_id}/kubernetes-inventory-sources/{id}", ArgName: "context_id,id", ExactJSON: true,
			Description: "close the exact Kubernetes inventory source and withdraw its read authority"},
		"path-context-assign": {Method: http.MethodPut, Path: "/v1/tests/{id}/entity-context", ArgName: "id",
			Description: "assign an owned test's context; --body with context_id; targetless noop has metadata only, destination paths keep one binding per tenant destination"},
		"path-resolve": {Method: http.MethodGet, Path: "/v1/tests/{id}/path/entities", Columns: []string{"ttl", "ip", "resolution", "health"}, ArgName: "id",
			Description: "show current canonical identity evidence; --query include_health=true adds original directional counters, with optional health_from, health_to, health_poll_gap and health_max_bps"},
	}},
	"tags": {Name: "tags", Summary: "tenant tag keys, context rules, assignments and NetBox preview", Ops: map[string]apiOp{
		"list":               {Method: http.MethodGet, Path: "/v1/tags", Columns: []string{"id", "key"}, Description: "list the tenant's complete bounded tag-key vocabulary"},
		"create":             {Method: http.MethodPost, Path: "/v1/tags", Description: "create a tag key; --body with key"},
		"test-set":           {Method: http.MethodPut, Path: "/v1/tests/{id}/tags", ArgName: "id", ExactJSON: true, Description: "give a test its tags; new keys are made (--body '{\"tags\":{\"service\":\"shop\"}}'; {} takes all off)"},
		"rename":             {Method: http.MethodPut, Path: "/v1/tags/{id}", ArgName: "id", Description: "rename a tag key; --body with key"},
		"delete":             {Method: http.MethodDelete, Path: "/v1/tags/{id}", ArgName: "id", Description: "delete a tag key and its dependent assignments/rules"},
		"rules-list":         {Method: http.MethodGet, Path: "/v1/entity-contexts/{context_id}/tag-rules", Columns: []string{"id", "tag_id", "target_kind", "match_kind", "value", "priority"}, ArgName: "context_id", Description: "page one owned routing context's tag rules; optional --query limit= and cursor="},
		"rules-create":       {Method: http.MethodPost, Path: "/v1/entity-contexts/{context_id}/tag-rules", ArgName: "context_id", Description: "create a CIDR, RE2 name or collected-SNMP tag rule; --body with tag_id, target_kind, match_kind and value"},
		"rules-update":       {Method: http.MethodPut, Path: "/v1/entity-contexts/{context_id}/tag-rules/{id}", ArgName: "context_id,id", Description: "replace one tag rule in its owned routing context"},
		"rules-delete":       {Method: http.MethodDelete, Path: "/v1/entity-contexts/{context_id}/tag-rules/{id}", ArgName: "context_id,id", Description: "delete one tag rule in its owned routing context"},
		"assignments-list":   {Method: http.MethodGet, Path: "/v1/entity-contexts/{context_id}/tag-assignments", Columns: []string{"id", "tag_id", "target_kind", "target_id", "value", "source"}, ArgName: "context_id", Description: "page manual and reviewed imported assignments with provenance"},
		"resolve":            {Method: http.MethodGet, Path: "/v1/entity-contexts/{context_id}/resolved-tags", ArgName: "context_id", Description: "resolve current effective tags; --query target_kind= and target_id=, or an exact exporter_agent_id=/exporter_source_ref= pair", Columns: []string{"key", "value", "source"}},
		"tests":              {Method: http.MethodPost, Path: "/v1/tags/tests/resolve", Description: "read current owned test tag context; --body-file with test_ids, --json preserves full values and exact revision", Columns: []string{"target_id", "context_id", "tag_revision"}},
		"assignments-create": {Method: http.MethodPost, Path: "/v1/entity-contexts/{context_id}/tag-assignments", ArgName: "context_id", Description: "create a manual assignment; --body with tag_id, target_kind, target_id or exporter source, and value"},
		"assignments-update": {Method: http.MethodPut, Path: "/v1/entity-contexts/{context_id}/tag-assignments/{id}", ArgName: "context_id,id", Description: "replace one manual assignment; imported values are read-only here"},
		"assignments-delete": {Method: http.MethodDelete, Path: "/v1/entity-contexts/{context_id}/tag-assignments/{id}", ArgName: "context_id,id", Description: "delete one manual assignment; imported values are read-only here"},
		"netbox-preview":     {Method: http.MethodPost, Path: "/v1/entity-contexts/{context_id}/tag-imports/netbox/preview", ArgName: "context_id", Description: "fresh role/site preview for an owned subject; --body with tag_id, field and target_kind/target_id or the exporter pair, optional source_id"},
		"netbox-apply":       {Method: http.MethodPost, Path: "/v1/entity-contexts/{context_id}/tag-imports/netbox/apply", ArgName: "context_id", Description: "apply a reviewed subject preview; --body with confirmed:true and the unchanged preview response"},
	}},
	"nms-import": {Name: "nms-import", Summary: "tenant-scoped incumbent NMS import", Ops: map[string]apiOp{
		"poll-proposals": {Method: http.MethodGet, Path: "/v1/nms-imports/poll-proposals", Columns: []string{"item_external_id", "host_external_id", "poll_seconds", "revision", "applied_at"},
			Description: "page inert applied Zabbix SNMP cadence proposals; requires --query context_id=<UUID> --query source_id=<UUID>; optional cursor and limit"},
		"rows": {Method: http.MethodGet, Path: "/v1/nms-imports/{id}/rows", Columns: []string{"row_number", "object_kind", "label", "address", "action", "reviewed"}, ArgName: "id",
			Description: "page redacted sealed source rows; requires --query context_id=<routing-context UUID>"},
		"dry-run": {Method: http.MethodGet, Path: "/v1/nms-imports/{id}/dry-run", Columns: []string{"row_number", "object_kind", "action", "current_label", "proposed_label", "changed_fields"}, ArgName: "id",
			Description: "page frozen destination changes; requires --query context_id=<routing-context UUID> --query review_hash=<frozen hash>"},
		"poll-target-preview": {Method: http.MethodPost, Path: "/v1/nms-imports/poll-target-preview",
			Description: "verify one applied Zabbix cadence against an exact current device-agent target; --body with context_id, source_id, item_external_id, agent_id and target_address"},
		"alert-target-preview": {Method: http.MethodPost, Path: "/v1/nms-imports/alert-target-preview",
			Description: "verify one inert LibreNMS port-down candidate against an exact current agent target; --body with context_id, source_id, rule_external_id, agent_id and target_address"},
		"alert-target-apply": {Method: http.MethodPost, Path: "/v1/nms-imports/alert-target-apply",
			Description: "create one disabled, channel-free native alert from an exact reviewed LibreNMS target; --body with context_id, source_id, rule_external_id, agent_id, target_address, plan_id, snapshot_hash and entity_id"},
		"configure-source": {Method: http.MethodPost, Path: "/v1/nms-imports/sources", SensitiveBody: true,
			Description: `configure a LibreNMS, PRTG or Orion HTTPS origin and tenant secret reference ("source_kind":"prtg" or "orion"); use --body-file <0600-file|->`},
		"disable-source": {Method: http.MethodPost, Path: "/v1/nms-imports/sources/{instance}/disable", ArgName: "instance",
			Description: `disable source egress and invalidate unfinished captures; --body with context_id ("source_kind":"prtg" or "orion" for such a source)`},
		"start-live": {Method: http.MethodPost, Path: "/v1/nms-imports/live-plans",
			Description: `Start a LibreNMS, PRTG or Orion review plan with context_id and instance_ref in the JSON body. Set "source_kind":"prtg" or "orion" for such a source, or "source_kind":"rmm" to sync a configured RMM site for review.`},
		"export-start": {Method: http.MethodPost, Path: "/v1/nms-imports/export-plans",
			Description: "start an inert Orion or PRTG documented-export preview; --body with context_id, source_kind and instance_ref"},
		"export-page": {Method: http.MethodPost, Path: "/v1/nms-imports/{id}/export-pages", ArgName: "id",
			SensitiveBody: true, ExactJSON: true, AllowJSONArray: true, MaxBodyBytes: 64 << 20,
			Description: "capture one raw JSON export page; --query context_id=<UUID> --query page_number=N --query first_row=N --query resource=<kind> --body-file <0600-file|->"},
		"export-seal": {Method: http.MethodPost, Path: "/v1/nms-imports/{id}/export-seal", ArgName: "id",
			Description: "seal an inert preview; --body with context_id, expected_pages and expected_rows"},
		"advance": {Method: http.MethodPost, Path: "/v1/nms-imports/{id}/advance", ArgName: "id",
			Description: "capture or verify one bounded LibreNMS, PRTG or Orion endpoint; --body with context_id"},
		"verify-before-apply": {Method: http.MethodPost, Path: "/v1/nms-imports/{id}/verify-before-apply", ArgName: "id",
			Description: "re-read one reviewed source endpoint; --body with context_id, snapshot_hash and review_hash"},
		"apply": {Method: http.MethodPost, Path: "/v1/nms-imports/{id}/apply", ArgName: "id",
			Description: "commit at most 100 reviewed rows; --body with context_id, snapshot_hash and review_hash"},
		"review-choices": {Method: http.MethodPost, Path: "/v1/nms-imports/{id}/review-choices", ArgName: "id",
			Description: "set at most 100 explicit source-row choices; --body with context_id, snapshot_hash and choices"},
		"finalize-review": {Method: http.MethodPost, Path: "/v1/nms-imports/{id}/finalize-review", ArgName: "id",
			Description: "freeze the complete dry-run choices; --body with context_id and snapshot_hash"},
	}},
	"change": {Name: "change", Summary: "change correlation events", Ops: map[string]apiOp{
		"list": {Method: http.MethodGet, Path: "/v1/changes"},
	}},
	"cmdb": {Name: "cmdb", Summary: "CMDB lookup", Ops: map[string]apiOp{
		"lookup": {Method: http.MethodGet, Path: "/v1/cmdb/lookup"},
	}},
	"compliance": {Name: "compliance", Summary: "segmentation and evidence", Ops: map[string]apiOp{
		"summary":  {Method: http.MethodGet, Path: "/v1/compliance", Columns: []string{"policy", "rule_id", "from", "to", "ports", "verdict", "violations"}},
		"evidence": {Method: http.MethodGet, Path: "/v1/compliance/evidence"},
		// P7: the whole auditor package in one signed document. `verify-bundle`
		// checks it OFFLINE, which is the point — an auditor must not have to
		// trust the server that produced it.
		"auditor-bundle": {Method: http.MethodGet, Path: "/v1/compliance/auditor-bundle",
			Description: "download the signed auditor evidence bundle"},
		"policies": {Method: http.MethodGet, Path: "/v1/compliance/policies", Columns: []string{"name", "revision", "updated_at"}, Description: "the tenant's own segmentation policies"},
		"policy":   {Method: http.MethodGet, Path: "/v1/compliance/policies/{name}", ArgName: "name", Description: "one policy and its revision"},
		"create-policy": {Method: http.MethodPost, Path: "/v1/compliance/policies",
			Description: `declare one: --body '{"policy": {"name": "vault", "zones": [{"name": "office", "cidrs": ["10.20.0.0/16"]}, {"name": "vault", "cidrs": ["10.10.0.0/16"]}], "rules": [{"id": "office-to-vault", "from": "office", "to": "vault"}]}}'`},
		"set-policy": {Method: http.MethodPut, Path: "/v1/compliance/policies/{name}", ArgName: "name",
			Description: `replace one: the same body with "revision": <read>`},
		"delete-policy": {Method: http.MethodDelete, Path: "/v1/compliance/policies/{name}", ArgName: "name", Description: "delete one with its verdicts"},
	}},
	"collector": {Name: "collector", Summary: "collector registration", Ops: map[string]apiOp{
		"register": {Method: http.MethodPost, Path: "/v1/collectors/register", Description: "register a bus collector from a one-time token"},
	}},
	"egress-allowlist": {Name: "egress-allowlist", Summary: "internal destinations approved for alert deliveries", Ops: map[string]apiOp{
		"list":   {Method: http.MethodGet, Path: "/v1/egress-allowlist", Columns: []string{"id", "entry", "note", "created_at"}},
		"add":    {Method: http.MethodPost, Path: "/v1/egress-allowlist", Description: "approve an exact hostname or private CIDR (--body '{\"entry\":\"10.20.30.0/24\"}'); requires test.allow_private"},
		"remove": {Method: http.MethodDelete, Path: "/v1/egress-allowlist/{id}", ArgName: "id", Description: "remove an approved destination; requires test.allow_private"},
	}},
	"cost": {Name: "cost", Summary: "network cost summary, the tenant's own cost maps and what its links cost", Ops: map[string]apiOp{
		"links":       {Method: http.MethodGet, Path: "/v1/cost/links", Columns: []string{"id", "name", "device", "if_name", "price_per_mbps", "commit_mbps", "currency"}, Description: "links that are paid for by the Mbps, with this month's and last month's cost (--json shows both)"},
		"add-link":    {Method: http.MethodPost, Path: "/v1/cost/links", Description: `price one: --body '{"name":"Transit A","device":"192.0.2.1","if_name":"xe-0/0/1","price_per_mbps":0.4,"commit_mbps":1000,"currency":"USD"}'`},
		"set-link":    {Method: http.MethodPut, Path: "/v1/cost/links/{id}", ArgName: "id"},
		"remove-link": {Method: http.MethodDelete, Path: "/v1/cost/links/{id}", ArgName: "id"},
		"summary":     {Method: http.MethodGet, Path: "/v1/cost/summary"},
		"maps":        {Method: http.MethodGet, Path: "/v1/cost/maps", Description: "the tenant's own zone, owner and budget maps with their revision"},
		"set-maps":    {Method: http.MethodPut, Path: "/v1/cost/maps", Description: `set them: --body '{"zones": "...", "services": "...", "budgets": "...", "revision": <read>}'`},
		"bill-check":  {Method: http.MethodPost, Path: "/v1/cost/bill-check", Description: "compare the network lines of an AWS, Azure or Google Cloud bill export with your own stored flows of that month; nothing of the bill is kept"},
	}},
	"coverage": {Name: "coverage", Summary: "native tenant-local coverage", Ops: map[string]apiOp{
		"vantages": {Method: http.MethodGet, Path: "/v1/coverage/vantages", Columns: []string{"test_name", "target", "region", "site", "status", "ready_agent_count", "agent_count", "last_evidence_at"}, Description: "show bounded tenant coverage and execution-cadence receipts"},
		"debt":     {Method: http.MethodGet, Path: "/v1/coverage/debt", Columns: []string{"plane", "label", "region", "site", "state", "next_action"}, Description: "show bounded cross-plane coverage debt and exact local evidence"},
	}},
	"dashboard": {Name: "dashboard", Summary: "saved tenant dashboards", Ops: map[string]apiOp{
		"list":   {Method: http.MethodGet, Path: "/v1/dashboards", Columns: []string{"id", "name", "preset", "shared", "updated_at"}},
		"create": {Method: http.MethodPost, Path: "/v1/dashboards"},
		"get":    {Method: http.MethodGet, Path: "/v1/dashboards/{id}", ArgName: "id"},
		"export": {Method: http.MethodGet, Path: "/v1/dashboards/{id}/manifest", ArgName: "id", Description: "write one deterministic redacted native manifest to stdout"},
		"import": {Method: http.MethodPost, Path: "/v1/dashboard-manifests/import", Description: "read a native manifest from a file or stdin, preview by default, and create only with --confirm"},
		"delete": {Method: http.MethodDelete, Path: "/v1/dashboards/{id}", ArgName: "id", Description: "delete a dashboard you own, with its schedules and reports"},
	}},
	"custom-dashboard": {Name: "custom-dashboard", Summary: "dashboards you build from panels", Ops: map[string]apiOp{
		"list":   {Method: http.MethodGet, Path: "/v1/custom-dashboards", Columns: []string{"id", "name", "shared", "updated_at"}},
		"get":    {Method: http.MethodGet, Path: "/v1/custom-dashboards/{id}", ArgName: "id"},
		"create": {Method: http.MethodPost, Path: "/v1/custom-dashboards", Description: "save a board (--body '{\"name\":\"NOC\",\"layout\":{\"window\":\"1h\",\"panels\":[{\"kind\":\"stat\",\"title\":\"Firing alerts\",\"metric\":\"firing_alerts\"}]}}')"},
		"update": {Method: http.MethodPut, Path: "/v1/custom-dashboards/{id}", ArgName: "id", Description: "replace a board you own (same body as create)"},
		"delete": {Method: http.MethodDelete, Path: "/v1/custom-dashboards/{id}", ArgName: "id", Description: "delete a board you own"},
		"screen": {Method: http.MethodPost, Path: "/v1/custom-dashboards/{id}/screens", ArgName: "id", Description: "get the code for a screen that shows this board (--body '{\"name\":\"Hallway\"}'); type it there at /ui/screen within ten minutes"},
	}},
	"device-discovery": {Name: "device-discovery", Summary: "scan private ranges with a device collector, review and add devices", Ops: map[string]apiOp{
		"collectors": {Method: http.MethodGet, Path: "/v1/device-discovery/collectors", Columns: []string{"id", "name", "hostname", "last_seen_at"}},
		"list":       {Method: http.MethodGet, Path: "/v1/device-discovery/jobs", Columns: []string{"id", "name", "collector_id", "status", "rescan_hours"}},
		"create":     {Method: http.MethodPost, Path: "/v1/device-discovery/jobs", Description: "queue a scan (--body '{\"name\":\"branch\",\"collector_id\":\"<id>\",\"ranges\":[\"10.1.0.0/24\"],\"credentials\":[{\"name\":\"snmp-prod\",\"transport\":\"snmpv2c\"}]}')"},
		"get":        {Method: http.MethodGet, Path: "/v1/device-discovery/jobs/{id}", ArgName: "id", Description: "a scan and the devices that answered"},
		"run":        {Method: http.MethodPost, Path: "/v1/device-discovery/jobs/{id}/run", ArgName: "id", Description: "scan again at the collector's next pull"},
		"review":     {Method: http.MethodPost, Path: "/v1/device-discovery/jobs/{id}/review", ArgName: "id", Description: "approve or ignore devices (--body '{\"approve\":[\"10.1.0.1\"]}'); approved devices are polled"},
		"devices":    {Method: http.MethodGet, Path: "/v1/device-discovery/devices", Columns: []string{"address", "job_id", "collector_id", "last_seen_at"}, Description: "the devices added from scans, and those streamed from the console; --output json also says which stream"},
		"stream":     {Method: http.MethodPost, Path: "/v1/device-discovery/jobs/{id}/stream", ArgName: "id", Description: "stream a monitored device's interface counters over gNMI besides polling it (--body '{\"address\":\"10.1.0.1\",\"credential\":\"gnmi-ro\",\"port\":9339}'); without a credential it stops"},
		"stream-own": {Method: http.MethodPost, Path: "/v1/device-discovery/devices/stream", Description: "stream a device that a collector's own file lists (--body '{\"collector_id\":\"ID\",\"address\":\"10.1.0.1\",\"credential\":\"gnmi-ro\",\"port\":9339}')"},
		"delete":     {Method: http.MethodDelete, Path: "/v1/device-discovery/jobs/{id}", ArgName: "id", Description: "delete a scan; devices approved through it stop being polled"},
	}},
	"dashboard-report": {Name: "dashboard-report", Summary: "local dashboard report inbox", Ops: map[string]apiOp{
		"schedules":       {Method: http.MethodGet, Path: "/v1/dashboard-report-schedules", Columns: []string{"id", "name", "cadence", "format", "enabled", "next_run_at", "last_run_at"}},
		"create-schedule": {Method: http.MethodPost, Path: "/v1/dashboard-report-schedules"},
		"update-schedule": {Method: http.MethodPatch, Path: "/v1/dashboard-report-schedules/{id}", ArgName: "id"},
		"generate":        {Method: http.MethodPost, Path: "/v1/dashboard-reports"},
		"artifacts":       {Method: http.MethodGet, Path: "/v1/dashboard-report-artifacts", Columns: []string{"id", "filename", "format", "generated_at", "body_bytes"}},
		"download":        {Method: http.MethodGet, Path: "/v1/dashboard-report-artifacts/{id}", ArgName: "id", Description: "download one audited PDF or CSV artifact"},
		"delete-schedule": {Method: http.MethodDelete, Path: "/v1/dashboard-report-schedules/{id}", ArgName: "id", Description: "delete a schedule you own; reports it made stay in the inbox"},
		"delete-artifact": {Method: http.MethodDelete, Path: "/v1/dashboard-report-artifacts/{id}", ArgName: "id", Description: "delete one report from the inbox"},
	}},
	"diagnostics": {Name: "diagnostics", Summary: "diagnostics and support bundle", Ops: map[string]apiOp{
		"status": {Method: http.MethodGet, Path: "/v1/diagnostics", Description: "show native local self-observability and actionable readiness findings"},
		"bundle": {Method: http.MethodGet, Path: "/v1/diagnostics/bundle"},
	}},
	"editions": {Name: "editions", Summary: "license and edition state", Ops: map[string]apiOp{
		"status": {Method: http.MethodGet, Path: "/v1/editions"},
	}},
	"explorer": {Name: "explorer", Summary: "structured and natural-language telemetry explorer", Ops: map[string]apiOp{
		"schema":           {Method: http.MethodGet, Path: "/v1/explorer/schema", ExactJSON: true},
		"query":            {Method: http.MethodPost, Path: "/v1/explorer/query", ExactJSON: true, MaxBodyBytes: 2 << 20, Description: "return exact rows plus a sanitized tenant-scoped logical execution receipt, or a stateless proposal with {source:flow,plan_only:true,question:...}; review then execute explicitly; --body-file accepts the complete flow grammar (8 groupings, matrix, nested filters, metrics, range and page controls)"},
		"compare":          {Method: http.MethodPost, Path: "/v1/explorer/compare", ExactJSON: true, MaxBodyBytes: 2 << 20, Description: "return aligned windows plus sanitized source and alignment execution receipts"},
		"snapshot-csv":     {Method: http.MethodGet, Path: "/v1/explorer/flow-snapshots/{id}/csv", ArgName: "id", VerifiedDownload: true, Description: "download the complete frozen CSV after verifying its length and SHA-256; --max-bytes adjusts the local export budget"},
		"view-list":        {Method: http.MethodGet, Path: "/v1/explorer/flow-views", Columns: []string{"id", "version", "favorite", "updated_at"}, ExactJSON: true, Description: "page private and tenant-shared complete queries; --query search=,label=,visibility=,owner=,sort=,tab=,after=,limit="},
		"view-get":         {Method: http.MethodGet, Path: "/v1/explorer/flow-views/{id}", ArgName: "id", ExactJSON: true},
		"view-create":      {Method: http.MethodPost, Path: "/v1/explorer/flow-views", ExactJSON: true, MaxBodyBytes: 2 << 20, Description: "save a complete definition; requires flow.views.write"},
		"view-update":      {Method: http.MethodPut, Path: "/v1/explorer/flow-views/{id}", ArgName: "id", ExactJSON: true, MaxBodyBytes: 2 << 20, Description: "replace definition with its exact decimal-text version"},
		"view-delete":      {Method: http.MethodDelete, Path: "/v1/explorer/flow-views/{id}", ArgName: "id", ExactJSON: true, Description: "delete own query; --query version=N is required"},
		"view-favorite":    {Method: http.MethodPut, Path: "/v1/explorer/flow-views/{id}/preferences", ArgName: "id", ExactJSON: true, Description: "set private favorite with a boolean favorite body"},
		"view-run":         {Method: http.MethodPost, Path: "/v1/explorer/flow-views/{id}/query", ArgName: "id", ExactJSON: true, Description: "execute current saved definition and comparison; no overrides"},
		"field-compare":    {Method: http.MethodPost, Path: "/v1/explorer/flow-views/{id}/field-comparison", ArgName: "id", ExactJSON: true, MaxBodyBytes: 4096, Description: "compare completed field rankings for an exact saved query revision"},
		"subscriber-usage": {Method: http.MethodPost, Path: "/v1/explorer/flow-views/{id}/subscriber-usage", ArgName: "id", ExactJSON: true, MaxBodyBytes: 4096, Description: "report exact observed usage by current subscriber prefix assignment"},
		"ddos-assess":      {Method: http.MethodPost, Path: "/v1/explorer/flow-views/{id}/ddos-assessment", ArgName: "id", ExactJSON: true, MaxBodyBytes: 4096, Description: "assess passive traffic evidence for an exact saved view and protected prefix"},
		"filter-list":      {Method: http.MethodGet, Path: "/v1/explorer/flow-filters", ExactJSON: true, Description: "list tenant-shared reusable filters; --query after= and --query limit= page results"},
		"filter-get":       {Method: http.MethodGet, Path: "/v1/explorer/flow-filters/{id}", ArgName: "id", ExactJSON: true},
		"filter-create":    {Method: http.MethodPost, Path: "/v1/explorer/flow-filters", ExactJSON: true, MaxBodyBytes: 2 << 20, Description: "save name, description and nested expression; requires flow.filters.write"},
		"filter-update":    {Method: http.MethodPut, Path: "/v1/explorer/flow-filters/{id}", ArgName: "id", ExactJSON: true, MaxBodyBytes: 2 << 20, Description: "replace name, description and expression with the observed version"},
		"filter-delete":    {Method: http.MethodDelete, Path: "/v1/explorer/flow-filters/{id}", ArgName: "id", ExactJSON: true, Description: "delete one observed filter version; --query version=N is required"},
	}},
	"endpoint": {Name: "endpoint", Summary: "endpoint/DEM fleet", Ops: map[string]apiOp{
		"list": {Method: http.MethodGet, Path: "/v1/endpoints", Columns: []string{"agent_name", "agent_id", "summary", "slow", "cause", "confidence", "last_seen_at"}},
	}},
	"fairness": {Name: "fairness", Summary: "tenant fairness posture", Ops: map[string]apiOp{
		"status": {Method: http.MethodGet, Path: "/v1/fairness"},
	}},
	"flow": {Name: "flow", Summary: "flow analytics", Ops: map[string]apiOp{
		"quality":   {Method: http.MethodGet, Path: "/v1/flows/ingest-quality", Description: "show bounded per-exporter ingest quality receipts"},
		"top":       {Method: http.MethodGet, Path: "/v1/flows/top", Description: "pivot top contributors with observed-by exporter counts and bucketed history; --query by=src|dst|pair|src_asn|dst_asn|as_name|src_country|dst_country|port|protocol|exporter|site; repeat --query filter=field:value to narrow"},
		"capacity":  {Method: http.MethodGet, Path: "/v1/flows/capacity", Columns: []string{"ts", "exporter", "iface", "bps", "pps"}},
		"anomalies": {Method: http.MethodGet, Path: "/v1/flows/anomalies", Columns: []string{"ts", "exporter", "iface", "current_bps", "baseline_bps", "sigma", "model"}},
		"peers":     {Method: http.MethodGet, Path: "/v1/flows/peering-candidates", Columns: []string{"asn", "name", "bits_per_second", "bytes_in", "bytes_out", "policy", "exchanges"}, Description: "the networks worth peering with: those that most traffic goes to and comes from (--query own_asn=64500 --query window=24h)"},
	}},
	"flow-sender": {Name: "flow-sender", Summary: "the routers your flow collectors take flow from", Ops: map[string]apiOp{
		"list":   {Method: http.MethodGet, Path: "/v1/flow-senders", Columns: []string{"address", "name", "site", "updated_at"}, Description: "the routers added in the console; --output json also has the collectors, with the address and ports a router sends to"},
		"save":   {Method: http.MethodPut, Path: "/v1/flow-senders/{address}", ArgName: "address", Description: "take flow from a router, or rename it (--body '{\"name\":\"hq-edge-1\",\"site\":\"HQ\"}')"},
		"remove": {Method: http.MethodDelete, Path: "/v1/flow-senders/{address}", ArgName: "address", Description: "stop taking flow from a router"},
	}},
	"notification-channel": {Name: "notification-channel", Summary: "where you hear from probectl: Slack, Teams, mail, a pager or a webhook", Ops: map[string]apiOp{
		"list":   {Method: http.MethodGet, Path: "/v1/notification-channels", Columns: []string{"id", "name", "type", "to", "incidents", "used_by", "problem"}, Description: "the channels, which rules send to each and how the last message went"},
		"create": {Method: http.MethodPost, Path: "/v1/notification-channels", Description: "add a channel (--body '{\"name\":\"NOC\",\"type\":\"slack\",\"url\":\"https://hooks.slack.com/services/...\",\"incidents\":\"warning\"}'; keep a secret out of the shell history with --body-file)"},
		"update": {Method: http.MethodPut, Path: "/v1/notification-channels/{id}", ArgName: "id", Description: "change a channel; leave url or secret out to keep the stored one"},
		"remove": {Method: http.MethodDelete, Path: "/v1/notification-channels/{id}", ArgName: "id", Description: "remove a channel that no rule uses"},
		"test":   {Method: http.MethodPost, Path: "/v1/notification-channels/{id}/test", ArgName: "id", Description: "send a test message, or the summary with --body '{\"message\":\"summary\"}', and say whether it arrived"},
	}},
	"governance": {Name: "governance", Summary: "data-governance policy (tenant self-service + provider)", Ops: map[string]apiOp{
		"policy":     {Method: http.MethodGet, Path: "/v1/governance/policy", Description: "read the calling tenant's own governance policy incl ai_remote_egress (Enterprise governance feature)"},
		"set-policy": {Method: http.MethodPut, Path: "/v1/governance/policy", Description: "set the calling tenant's own governance policy incl ai_remote_egress; audited in the tenant chain"},
		"tenant":     {Method: http.MethodGet, Path: "/provider/v1/tenants/{id}/governance", ArgName: "id"},
		"set-tenant": {Method: http.MethodPut, Path: "/provider/v1/tenants/{id}/governance", ArgName: "id"},
	}},
	"hierarchy": {Name: "hierarchy", Summary: "tenant org/team/project hierarchy", Ops: map[string]apiOp{
		"show":           {Method: http.MethodGet, Path: "/v1/hierarchy", Columns: []string{"id", "name", "slug", "teams"}},
		"create-org":     {Method: http.MethodPost, Path: "/v1/hierarchy/orgs"},
		"create-team":    {Method: http.MethodPost, Path: "/v1/hierarchy/orgs/{id}/teams", ArgName: "id"},
		"create-project": {Method: http.MethodPost, Path: "/v1/hierarchy/teams/{id}/projects", ArgName: "id"},
	}},
	"identity": {Name: "identity", Summary: "tenant identity-provider settings", Ops: map[string]apiOp{
		"settings":     {Method: http.MethodGet, Path: "/v1/identity/settings"},
		"set-settings": {Method: http.MethodPut, Path: "/v1/identity/settings"},
		"saml":         {Method: http.MethodGet, Path: "/v1/identity/saml", Description: "the tenant's SAML IdP and the service provider URLs to register at it"},
		"set-saml":     {Method: http.MethodPut, Path: "/v1/identity/saml", Description: "set the SAML IdP (--body '{\"idp_metadata_xml\":\"<EntityDescriptor ...>\",\"base_url\":\"https://probectl.example.com\"}'); assertions must be signed"},
		"remove-saml":  {Method: http.MethodDelete, Path: "/v1/identity/saml", Description: "remove the SAML IdP; sign-in falls back to OIDC"},
	}},
	"incident": {Name: "incident", Summary: "incidents and correlations", Ops: map[string]apiOp{
		"verdict": {Method: http.MethodPost, Path: "/v1/incidents/{id}/verdict", ArgName: "id", ExactJSON: true,
			Description: "preview cited fault-domain hypotheses for an explicit observation window; missing coverage remains unknown"},
		"impact": {Method: http.MethodPost, Path: "/v1/incidents/{id}/impact", ArgName: "id", ExactJSON: true,
			Description: "compare complete observed incident traffic with the same window a week earlier, with current-source and customer-prefix citations"},
		"list":        {Method: http.MethodGet, Path: "/v1/incidents", Columns: []string{"id", "title", "severity", "status", "started_at", "recovered_at"}},
		"get":         {Method: http.MethodGet, Path: "/v1/incidents/{id}", ArgName: "id"},
		"ddos-report": {Method: http.MethodGet, Path: "/v1/incidents/{id}/ddos-report", ArgName: "id", ExactJSON: true, Description: "read the tenant incident report for a cited rule and fingerprint"},
		"update":      {Method: http.MethodPatch, Path: "/v1/incidents/{id}", ArgName: "id"},
		"take":        {Method: http.MethodPatch, Path: "/v1/incidents/{id}", ArgName: "id", Sends: `{"taken":true}`, Description: "say that you are on it; everybody sees your name. If somebody has it, take it over with --body '{\"taken\":true,\"taken_from\":\"their user_id\"}'"},
		"release":     {Method: http.MethodPatch, Path: "/v1/incidents/{id}", ArgName: "id", Sends: `{"taken":false}`, Description: "say that you are not on it any more"},
		"resolve":     {Method: http.MethodPatch, Path: "/v1/incidents/{id}", ArgName: "id", Sends: `{"status":"resolved"}`, Description: "close it"},
		"reopen":      {Method: http.MethodPatch, Path: "/v1/incidents/{id}", ArgName: "id", Sends: `{"status":"open"}`, Description: "open it again"},
		"changes": {
			Method: http.MethodGet, Path: "/v1/incidents/{id}/changes", ArgName: "id", Columns: []string{"score", "reason", "event"},
		},
		"journal":        {Method: http.MethodGet, Path: "/v1/incidents/{id}/journal", Columns: []string{"created_at", "kind", "body", "created_by"}, ArgName: "id", Description: "list the tenant-local inert investigation journal"},
		"journal-append": {Method: http.MethodPost, Path: "/v1/incidents/{id}/journal", ArgName: "id", Description: "append a plain-text note or re-authorized cited checkpoint"},
		"cis":            {Method: http.MethodGet, Path: "/v1/incidents/{id}/cis", ArgName: "id"},
		"share": {
			Method: http.MethodPost, Path: "/v1/incidents/{id}/shares", ArgName: "id",
			Description: "create an expiring redacted cited-evidence snapshot",
		},
		"export": {
			Method: http.MethodPost, Path: "/v1/incidents/{id}/exports", ArgName: "id",
			Description: "export an immutable signed probectl-evidence/v1 package; use incident verify for offline verification",
		},
		"draft": {
			Method: http.MethodPost, Path: "/v1/incidents/{id}/drafts", ArgName: "id", ExactJSON: true,
			Description: "generate a cited carrier ticket, postmortem or executive summary with its signed source package",
		},
		"ungroup": {
			Method: http.MethodPost, Path: "/v1/incidents/{id}/correlation-overrides", ArgName: "id",
			Description: "detach one falsely grouped signal and persist an audited exclusion until explicit reversal",
		},
		"reverse-override": {
			Method: http.MethodPost, Path: "/v1/incidents/{id}/correlation-overrides/{override_id}/reverse", ArgName: "id",
			Description: "reverse one durable correlation override without deleting either incident timeline",
		},
		"shared": {
			Method: http.MethodGet, Path: "/v1/incident-shares/{id}", ArgName: "id",
			Description: "read an authenticated same-tenant incident snapshot",
		},
		"share-revoke": {
			Method: http.MethodDelete, Path: "/v1/incident-shares/{id}", ArgName: "id",
			Description: "revoke a live same-tenant incident snapshot; requires incident.write",
		},
	}},
	"inventory-view": {Name: "inventory-view", Summary: "saved inventory list views", Ops: map[string]apiOp{
		"list":   {Method: http.MethodGet, Path: "/v1/inventory/views", Columns: []string{"id", "name", "surface", "updated_at"}},
		"create": {Method: http.MethodPost, Path: "/v1/inventory/views"},
		"get":    {Method: http.MethodGet, Path: "/v1/inventory/views/{id}", ArgName: "id"},
		"delete": {Method: http.MethodDelete, Path: "/v1/inventory/views/{id}", ArgName: "id", Description: "delete one of your saved views"},
	}},
	"isolation": {Name: "isolation", Summary: "tenant and provider isolation model operations", Ops: map[string]apiOp{
		"status":       {Method: http.MethodGet, Path: "/v1/isolation/status", Description: "show this tenant's effective isolation posture"},
		"tenants":      {Method: http.MethodGet, Path: "/provider/v1/tenants"},
		"set-tenant":   {Method: http.MethodPatch, Path: "/provider/v1/tenants/{id}", ArgName: "id"},
		"governance":   {Method: http.MethodGet, Path: "/provider/v1/tenants/{id}/governance", ArgName: "id"},
		"set-fairness": {Method: http.MethodPut, Path: "/provider/v1/tenants/{id}/fairness", ArgName: "id"},
	}},
	"lifecycle": {Name: "lifecycle", Summary: "tenant data lifecycle", Ops: map[string]apiOp{
		"erase":                        {Method: http.MethodPost, Path: "/v1/lifecycle/erase"},
		"export":                       {Method: http.MethodGet, Path: "/v1/lifecycle/export"},
		"retention":                    {Method: http.MethodGet, Path: "/v1/lifecycle/retention"},
		"set-retention":                {Method: http.MethodPut, Path: "/v1/lifecycle/retention"},
		"prospect":                     {Method: http.MethodGet, Path: "/v1/lifecycle/prospect"},
		"start-prospect":               {Method: http.MethodPost, Path: "/v1/lifecycle/prospect"},
		"convert-prospect":             {Method: http.MethodPost, Path: "/v1/lifecycle/prospect/convert"},
		"revoke-prospect-consent":      {Method: http.MethodPost, Path: "/v1/lifecycle/prospect/revoke-consent"},
		"prospect-provider-access":     {Method: http.MethodGet, Path: "/v1/lifecycle/prospect/provider-access"},
		"set-prospect-provider-access": {Method: http.MethodPost, Path: "/v1/lifecycle/prospect/provider-access", ExactJSON: true},
		"subject-erase":                {Method: http.MethodPost, Path: "/v1/lifecycle/subjects/erase"},
		"subject-export":               {Method: http.MethodPost, Path: "/v1/lifecycle/subjects/export"},
	}},
	"me": {Name: "me", Summary: "current principal", Ops: map[string]apiOp{
		"show": {Method: http.MethodGet, Path: "/v1/me"},
	}},
	"metric": {Name: "metric", Summary: "Grafana/Prometheus query surfaces", Ops: map[string]apiOp{
		"labels":           {Method: http.MethodGet, Path: "/v1/grafana/api/v1/labels"},
		"labels-post":      {Method: http.MethodPost, Path: "/v1/grafana/api/v1/labels"},
		"label-values":     {Method: http.MethodGet, Path: "/v1/grafana/api/v1/label/{name}/values", ArgName: "name"},
		"metadata":         {Method: http.MethodGet, Path: "/v1/grafana/api/v1/metadata"},
		"query":            {Method: http.MethodGet, Path: "/v1/grafana/api/v1/query"},
		"query-post":       {Method: http.MethodPost, Path: "/v1/grafana/api/v1/query"},
		"query-range":      {Method: http.MethodGet, Path: "/v1/grafana/api/v1/query_range"},
		"query-range-post": {Method: http.MethodPost, Path: "/v1/grafana/api/v1/query_range"},
		"series":           {Method: http.MethodGet, Path: "/v1/grafana/api/v1/series"},
		"series-post":      {Method: http.MethodPost, Path: "/v1/grafana/api/v1/series"},
		"buildinfo":        {Method: http.MethodGet, Path: "/v1/grafana/api/v1/status/buildinfo"},
		"federate":         {Method: http.MethodGet, Path: "/v1/prometheus/federate"},
	}},
	"otlp": {Name: "otlp", Summary: "OTLP tokens and stored signals", Ops: map[string]apiOp{
		"tokens":        {Method: http.MethodGet, Path: "/v1/otlp-tokens", Columns: []string{"id", "name", "created_at", "last_used_at", "revoked_at"}},
		"create-token":  {Method: http.MethodPost, Path: "/v1/otlp-tokens"},
		"delete-token":  {Method: http.MethodDelete, Path: "/v1/otlp-tokens/{id}", ArgName: "id"},
		"export":        {Method: http.MethodGet, Path: "/v1/otlp-export", Description: "where this tenant sends its test results, and how the last ones went"},
		"set-export":    {Method: http.MethodPut, Path: "/v1/otlp-export", Description: "send test results as OpenTelemetry metrics (--body '{\"endpoint\":\"https://collector.example.com:4318\",\"header\":\"Authorization\",\"secret\":\"Bearer ...\"}')"},
		"test-export":   {Method: http.MethodPost, Path: "/v1/otlp-export/test", Description: "send one made-up result there now"},
		"remove-export": {Method: http.MethodDelete, Path: "/v1/otlp-export", Description: "send results nowhere"},
		"logs":          {Method: http.MethodGet, Path: "/v1/otlp/logs"},
		"traces":        {Method: http.MethodGet, Path: "/v1/otlp/traces"},
	}},
	"outage": {Name: "outage", Summary: "internet outage view", Ops: map[string]apiOp{
		"list": {Method: http.MethodGet, Path: "/v1/outages", Description: "outages that public sources and your own tests show, and the networks your tests reach; --query q=cloudflare,ongoing=true,limit=20"},
	}},
	"oncall": {Name: "oncall", Summary: "on-call alert and incident view", Ops: map[string]apiOp{
		"status":         {Method: http.MethodGet, Path: "/v1/oncall/status"},
		"alerts":         {Method: http.MethodGet, Path: "/v1/alerts/active", Columns: []string{"rule_name", "severity", "sentence", "measured_by", "since"}},
		"ack":            {Method: http.MethodPost, Path: "/v1/alerts/active/ack"},
		"silence":        {Method: http.MethodPost, Path: "/v1/alerts/active/silence"},
		"incidents":      {Method: http.MethodGet, Path: "/v1/incidents"},
		"changes":        {Method: http.MethodGet, Path: "/v1/changes", ExactJSON: true, Description: "read original owned-router and config change metadata; follow next_cursor with --query cursor=...; optional from, to and limit select the admitted page, never total history"},
		"change-effects": {Method: http.MethodGet, Path: "/v1/changes/{id}/effects", ArgName: "id", ExactJSON: true, Description: "compare original before/after measurements for an exact change ID; explicit --query from=RFC3339 and --query to=RFC3339 are required; unavailable evidence remains unknown"},
		"test":           {Method: http.MethodPost, Path: "/v1/oncall/test", Description: "send an on-call connector test notification"},
	}},
	"provider": {Name: "provider", Summary: "provider/MSP operator plane", Ops: map[string]apiOp{
		"bootstrap":                  {Method: http.MethodPost, Path: "/provider/v1/auth/bootstrap", Description: "create the first provider admin from the single-use deployment bootstrap token", SensitiveBody: true},
		"enroll-start":               {Method: http.MethodPost, Path: "/provider/v1/auth/enroll/start", Description: "exchange an operator enrollment token for the one-time TOTP binding", SensitiveBody: true},
		"enroll-complete":            {Method: http.MethodPost, Path: "/provider/v1/auth/enroll/complete", Description: "verify TOTP, set the password, and activate the provider operator", SensitiveBody: true},
		"login":                      {Method: http.MethodPost, Path: "/provider/v1/auth/login", Description: "authenticate a provider operator with password and TOTP", SensitiveBody: true},
		"logout":                     {Method: http.MethodPost, Path: "/provider/v1/auth/logout", Description: "end the current provider operator session"},
		"me":                         {Method: http.MethodGet, Path: "/provider/v1/me"},
		"license":                    {Method: http.MethodGet, Path: "/provider/v1/license"},
		"operators":                  {Method: http.MethodGet, Path: "/provider/v1/operators"},
		"create-operator":            {Method: http.MethodPost, Path: "/provider/v1/operators"},
		"operator-status":            {Method: http.MethodPost, Path: "/provider/v1/operators/{id}/status", ArgName: "id"},
		"reissue-enrollment":         {Method: http.MethodPost, Path: "/provider/v1/operators/{id}/enrollment", ArgName: "id", Description: "give an operator who never finished enrolling a new one-time token"},
		"tenants":                    {Method: http.MethodGet, Path: "/provider/v1/tenants"},
		"brand":                      {Method: http.MethodGet, Path: "/provider/v1/tenants/{id}/brand", ArgName: "id", BrandRevision: true, Description: "read a customer brand and its current revision"},
		"set-brand":                  {Method: http.MethodPut, Path: "/provider/v1/tenants/{id}/brand", ArgName: "id", BrandRevision: true, Description: "replace a customer brand using the current revision and a complete JSON document"},
		"create-tenant":              {Method: http.MethodPost, Path: "/provider/v1/tenants"},
		"update-tenant":              {Method: http.MethodPatch, Path: "/provider/v1/tenants/{id}", ArgName: "id"},
		"suspend-tenant":             {Method: http.MethodPost, Path: "/provider/v1/tenants/{id}/suspend", ArgName: "id"},
		"resume-tenant":              {Method: http.MethodPost, Path: "/provider/v1/tenants/{id}/resume", ArgName: "id"},
		"offboard-tenant":            {Method: http.MethodPost, Path: "/provider/v1/tenants/{id}/offboard", ArgName: "id"},
		"erase-tenant":               {Method: http.MethodPost, Path: "/provider/v1/tenants/{id}/erase", ArgName: "id"},
		"fleet":                      {Method: http.MethodGet, Path: "/provider/v1/fleet"},
		"monthly-reports":            {Method: http.MethodPost, Path: "/provider/v1/tenants/{id}/monthly-reports", ArgName: "id", Description: "queue tenant-consented monthly work; body contains a retry-stable request_id; returns only operational counts"},
		"monthly-report-progress":    {Method: http.MethodGet, Path: "/provider/v1/tenants/{id}/monthly-reports/{request_id}", ArgName: "id,request_id", Description: "read report operation progress without queueing work or fetching report content"},
		"prospect-report-status":     {Method: http.MethodGet, Path: "/provider/v1/tenants/{id}/prospect-report", ArgName: "id", Description: "read the tenant-consented prospect phase and current request revisions"},
		"request-prospect-report":    {Method: http.MethodPost, Path: "/provider/v1/tenants/{id}/prospect-report", ArgName: "id", ExactJSON: true, Description: "request a due prospect assessment using the current engagement and grant revisions"},
		"ddos-reports":               {Method: http.MethodPost, Path: "/provider/v1/tenants/{id}/ddos-reports", ArgName: "id", Description: "queue tenant-consented DDoS report runs with a retry-stable request_id"},
		"ddos-report-progress":       {Method: http.MethodGet, Path: "/provider/v1/tenants/{id}/ddos-reports/{request_id}", ArgName: "id,request_id", Description: "read DDoS report operation counts"},
		"compliance-reports":         {Method: http.MethodPost, Path: "/provider/v1/tenants/{id}/compliance-reports", ArgName: "id", Description: "queue tenant-consented compliance evidence runs with a retry-stable request_id"},
		"compliance-report-progress": {Method: http.MethodGet, Path: "/provider/v1/tenants/{id}/compliance-reports/{request_id}", ArgName: "id,request_id", Description: "read compliance report operation counts"},
		"provisioning":               {Method: http.MethodGet, Path: "/provider/v1/tenants/provisioning", Description: "list stranded tenant provisioning attempts"},
		"abandon-provision":          {Method: http.MethodPost, Path: "/provider/v1/tenants/provisioning/{id}/abandon", ArgName: "id", Description: "tear down and abandon one stranded tenant provisioning attempt"},
		"quarantine":                 {Method: http.MethodGet, Path: "/provider/v1/tenants/quarantine", Description: "list the tenants control-plane replicas hold quarantined: the failed isolation check, plane, cause, fix, replica and when it was last re-checked"},
		"breakglass":                 {Method: http.MethodGet, Path: "/provider/v1/breakglass"},
		"request-breakglass":         {Method: http.MethodPost, Path: "/provider/v1/breakglass"},
		"revoke-breakglass":          {Method: http.MethodPost, Path: "/provider/v1/breakglass/{id}/revoke", ArgName: "id"},
		"breakglass-results":         {Method: http.MethodGet, Path: "/provider/v1/breakglass/{id}/results", ArgName: "id"},
		"audit":                      {Method: http.MethodGet, Path: "/provider/v1/audit", Description: "page the provider audit stream (admin): every operator action, break-glass step and provisioning outcome; ?order=desc for newest first, after=/before= cursors, actor=/action=/target= filters", Columns: auditColumns},
		"consent":                    {Method: http.MethodGet, Path: "/provider/v1/consent", Description: "tenant admin: list break-glass requests and active grants (session cookie)", SessionAuth: true},
		"decide-consent":             {Method: http.MethodPost, Path: "/provider/v1/consent/{id}", ArgName: "id", Description: "tenant admin: approve or deny a break-glass request (session cookie)", SessionAuth: true},
		"revoke-consent":             {Method: http.MethodPost, Path: "/provider/v1/consent/{id}/revoke", ArgName: "id", Description: "tenant admin: end a break-glass grant the tenant approved (session cookie)", SessionAuth: true},
		"fairness":                   {Method: http.MethodGet, Path: "/provider/v1/fairness"},
		"set-fairness":               {Method: http.MethodPut, Path: "/provider/v1/tenants/{id}/fairness", ArgName: "id"},
	}},
	"remediation": {Name: "remediation", Summary: "human-gated remediation proposals", Ops: map[string]apiOp{
		"list":              {Method: http.MethodGet, Path: "/v1/remediation/proposals"},
		"create":            {Method: http.MethodPost, Path: "/v1/remediation/proposals"},
		"rtbh-templates":    {Method: http.MethodGet, Path: "/v1/remediation/rtbh-templates", Columns: []string{"id", "provider", "session_asn", "community", "scope"}, ExactJSON: true, Description: "read documented transit RTBH policy templates"},
		"rtbh-preview":      {Method: http.MethodPost, Path: "/v1/remediation/rtbh-preview", ExactJSON: true, Description: "measure an owned destination prefix and its configured benign traffic"},
		"rtbh-propose":      {Method: http.MethodPost, Path: "/v1/remediation/rtbh-proposals", ExactJSON: true, Description: "file the exact routing preview for independent review"},
		"rtbh-review":       {Method: http.MethodGet, Path: "/v1/remediation/proposals/{id}/routing-review", ArgName: "id", ExactJSON: true, Description: "read the current evidence for an owned routing review"},
		"flowspec-preview":  {Method: http.MethodPost, Path: "/v1/remediation/flowspec-preview", ExactJSON: true, Description: "measure a FlowSpec match against owned observations"},
		"flowspec-propose":  {Method: http.MethodPost, Path: "/v1/remediation/flowspec-proposals", ExactJSON: true, Description: "file the exact FlowSpec preview for independent review"},
		"flowspec-review":   {Method: http.MethodGet, Path: "/v1/remediation/proposals/{id}/flowspec-review", ArgName: "id", ExactJSON: true, Description: "read current evidence for an owned FlowSpec review"},
		"flowspec-qualify":  {Method: http.MethodPost, Path: "/v1/remediation/proposals/{id}/flowspec-qualification", ArgName: "id", ExactJSON: true, Description: "check an owned measured FlowSpec rule against a documented router profile"},
		"flowspec-approve":  {Method: http.MethodPost, Path: "/v1/remediation/proposals/{id}/flowspec-approve", ArgName: "id", ExactJSON: true, SessionAuth: true, Description: "approve the displayed FlowSpec evidence using a current interactive session"},
		"diversion-preview": {Method: http.MethodPost, Path: "/v1/remediation/diversion-preview", ExactJSON: true, Description: "compare a local diversion proposal against the protected traffic scope"},
		"diversion-propose": {Method: http.MethodPost, Path: "/v1/remediation/diversion-proposals", SessionAuth: true, ExactJSON: true, Description: "file the exact local diversion preview for independent review"},
		"diversion-review":  {Method: http.MethodGet, Path: "/v1/remediation/proposals/{id}/diversion-review", ArgName: "id", ExactJSON: true, Description: "read a scoped local diversion proposal and recorded receipt"},
		"diversion-approve": {Method: http.MethodPost, Path: "/v1/remediation/proposals/{id}/diversion-approve", ArgName: "id", SessionAuth: true, ExactJSON: true, Description: "approve the exact local diversion preview with an interactive session"},
		"flowspec-handoff":  {Method: http.MethodGet, Path: "/v1/remediation/proposals/{id}/flowspec-handoff", ArgName: "id", ExactJSON: true, Description: "read the exact approved handoff and current expiry state"},
		"flowspec-withdraw": {Method: http.MethodPost, Path: "/v1/remediation/proposals/{id}/flowspec-withdraw", ArgName: "id", ExactJSON: true, SessionAuth: true, Description: "request withdrawal of the exact approved handoff"},
		"get":               {Method: http.MethodGet, Path: "/v1/remediation/proposals/{id}", ArgName: "id"},
		"approve":           {Method: http.MethodPost, Path: "/v1/remediation/proposals/{id}/approve", ArgName: "id", SessionAuth: true, Description: "record an independent human approval using an interactive tenant session"},
		"reject":            {Method: http.MethodPost, Path: "/v1/remediation/proposals/{id}/reject", ArgName: "id"},
	}},
	"result": {Name: "result", Summary: "synthetic results", Ops: map[string]apiOp{
		"latest":  {Method: http.MethodGet, Path: "/v1/results/latest", Columns: resultColumns},
		"history": {Method: http.MethodGet, Path: "/v1/results/history", Description: "recent results inside the trailing window (oldest first)", Columns: resultColumns},
	}},
	"rollout": {Name: "rollout", Summary: "fleet rollouts", Ops: map[string]apiOp{
		"list": {Method: http.MethodGet, Path: "/v1/rollouts"},
		"create": {Method: http.MethodPost, Path: "/v1/rollouts", BodyPairs: map[string]string{"executable": "executables", "manifest": "manifests"},
			Description: "plan a staged rollout; --executable <os>/<arch>=sha256:<hex> (repeatable) records the agent binary digest the release's signed checksums list for each platform, which verification compares with what every agent measures itself running; for agents in Kubernetes put \"kubernetes\": true in the body and add --manifest <os>/<arch>=sha256:<hex> for each platform of the image"},
		"get":     {Method: http.MethodGet, Path: "/v1/rollouts/{id}", ArgName: "id"},
		"advance": {Method: http.MethodPost, Path: "/v1/rollouts/{id}/advance", ArgName: "id"},
		"halt":    {Method: http.MethodPost, Path: "/v1/rollouts/{id}/halt", ArgName: "id"},
		"resume":  {Method: http.MethodPost, Path: "/v1/rollouts/{id}/resume", ArgName: "id"},
		"verify":  {Method: http.MethodPost, Path: "/v1/rollouts/{id}/verify", ArgName: "id"},
	}},
	"rum": {Name: "rum", Summary: "real-user monitoring", Ops: map[string]apiOp{
		"summary": {Method: http.MethodGet, Path: "/v1/rum"},
	}},
	"secret": {Name: "secret", Summary: "secret backend health", Ops: map[string]apiOp{
		"health": {Method: http.MethodGet, Path: "/v1/secrets/health"},
	}},
	"siem": {Name: "siem", Summary: "SIEM export status", Ops: map[string]apiOp{
		"status": {Method: http.MethodGet, Path: "/v1/siem/status", Description: "show SIEM export posture"},
	}},
	"directory": {Name: "directory", Summary: "people and roles (tenant RBAC without SCIM)", Ops: map[string]apiOp{
		"users":       {Method: http.MethodGet, Path: "/v1/directory/users", Columns: []string{"id", "email", "display_name", "status", "roles"}, Description: "list the tenant's users with their bound roles"},
		"roles":       {Method: http.MethodGet, Path: "/v1/directory/roles", Description: "list roles with permissions and member counts"},
		"create-user": {Method: http.MethodPost, Path: "/v1/directory/users", Description: "create a person before first login; --body '{\"email\":\"a@x\",\"role\":\"editor\"}'"},
		"grant":       {Method: http.MethodPost, Path: "/v1/directory/users/{id}/roles", ArgName: "id", Description: "bind a role: --body '{\"role\":\"editor\"}'; delegate it to one branch with \"scope_type\":\"org|team|project\",\"scope_id\":\"<id>\""},
		"revoke":      {Method: http.MethodDelete, Path: "/v1/directory/users/{id}/roles/{role}", ArgName: "id,role", Description: "remove a role from a user (the last administrator is refused); --query scope_type=org --query scope_id=<id> removes a delegated one"},
	}},
	"scim": {Name: "scim", Summary: "SCIM identity-provider tokens", Ops: map[string]apiOp{
		"tokens": {Method: http.MethodGet, Path: "/v1/directory/scim-tokens", Columns: []string{"id", "name", "roles", "created_at", "last_used_at", "expires_at", "revoked_at"},
			Description: "directory-sync tokens and the roles each may manage; one with no roles listed manages every role"},
		"create-token": {Method: http.MethodPost, Path: "/v1/directory/scim-tokens",
			Description: `mint a directory-sync token, shown once: --body '{"name":"okta","roles":["viewer","editor"]}' (leave roles out to let it manage every role)`},
		"revoke-token": {Method: http.MethodDelete, Path: "/v1/directory/scim-tokens/{id}", ArgName: "id"},
	}},
	"key": {Name: "key", Summary: "security key posture", Ops: map[string]apiOp{
		"list": {Method: http.MethodGet, Path: "/v1/security/keys", Columns: []string{"version", "mode", "state", "created_at", "retired_at"}},
		"rotate": {Method: http.MethodPost, Path: "/v1/security/keys/rotate",
			Description: `rotate the tenant key; --body {"mode":"managed"}, {"mode":"byok","byok_ref":"..."} or {"mode":"hyok","kms_key_url":"https://kms/v1/transit/keys/<name>","byok_ref":"<token reference>"}`},
	}},
	"slo": {Name: "slo", Summary: "SLO status, OpenSLO export and the tenant's own SLO definitions", Ops: map[string]apiOp{
		"list":        {Method: http.MethodGet, Path: "/v1/slos", Columns: []string{"name", "service", "objective", "attainment", "error_budget_remaining", "total_events"}},
		"export":      {Method: http.MethodGet, Path: "/v1/slos/openslo"},
		"definitions": {Method: http.MethodGet, Path: "/v1/slos/definitions", Columns: []string{"name", "revision", "updated_at"}, Description: "the tenant's own OpenSLO definitions with their revisions"},
		"get":         {Method: http.MethodGet, Path: "/v1/slos/definitions/{name}", ArgName: "name", Description: "one tenant SLO definition"},
		"create":      {Method: http.MethodPost, Path: "/v1/slos/definitions", Description: `create a tenant SLO: --body '{"document": "<OpenSLO YAML or JSON>"}' (or --body-file)`},
		"update":      {Method: http.MethodPut, Path: "/v1/slos/definitions/{name}", ArgName: "name", Description: "edit a tenant SLO: the body carries the document and the revision you read"},
		"delete":      {Method: http.MethodDelete, Path: "/v1/slos/definitions/{name}", ArgName: "name", Description: "delete a tenant SLO"},
	}},
	"threat": {Name: "threat", Summary: "threat detections and intel status", Ops: map[string]apiOp{
		"detections":   {Method: http.MethodGet, Path: "/v1/threat/detections"},
		"intel-status": {Method: http.MethodGet, Path: "/v1/threat/intel/status"},
		"rules":        {Method: http.MethodGet, Path: "/v1/threat/rules", Description: "the live NDR rule set (embedded defaults merged with the detection-as-code overlay)"},
		"mutes":        {Method: http.MethodGet, Path: "/v1/threat/mutes", Columns: []string{"id", "kind", "target", "reason", "expires_at"}, Description: "what this tenant has muted"},
		"mute":         {Method: http.MethodPost, Path: "/v1/threat/mutes", Description: "mute a kind, a target or both (--body '{\"kind\":\"ndr.beaconing\",\"target\":\"192.0.2.10\",\"reason\":\"backup job\"}'); optional expires_at"},
		"unmute":       {Method: http.MethodDelete, Path: "/v1/threat/mutes/{id}", ArgName: "id", Description: "end a mute; the next detection is raised again"},
	}},
	"opendata": {Name: "opendata", Summary: "open-data enrichment lookup", Ops: map[string]apiOp{
		"enrich":   {Method: http.MethodGet, Path: "/v1/opendata/enrichment", Description: "open-data context for one IP (--query ip=<addr>)"},
		"networks": {Method: http.MethodGet, Path: "/v1/opendata/networks", Columns: []string{"asn", "name"}, Description: "what networks are called (--query asn=64500,64501)"},
	}},
	"public-data": {Name: "public-data", Summary: "the shared public data the server may fetch", Ops: map[string]apiOp{
		"list": {Method: http.MethodGet, Path: "/v1/public-data", Columns: []string{"source", "on", "decided_by", "status", "items", "last_success", "detail"}, Description: "every source, whether it is on and how it is doing"},
		"set":  {Method: http.MethodPut, Path: "/v1/public-data/{source}", ArgName: "source", Description: "turn a source on or off for the whole server: networks, outages, routes, route-origins or threats (--body '{\"on\":true}')"},
	}},
	"tls": {Name: "tls", Summary: "TLS/certificate posture", Ops: map[string]apiOp{
		"posture": {Method: http.MethodGet, Path: "/v1/tls/posture", Columns: []string{"target", "state", "severity", "tls_version", "cipher", "freshness", "observed_at"}},
	}},
	"topology": {Name: "topology", Summary: "topology and what-if simulation", Ops: map[string]apiOp{
		"show":          {Method: http.MethodGet, Path: "/v1/topology", Description: "Include cloud inventory with --query include_cloud=true. For Kubernetes inventory, use --query context_id=<uuid> --query include_kubernetes=true."},
		"whatif":        {Method: http.MethodPost, Path: "/v1/topology/whatif"},
		"whatif-export": {Method: http.MethodGet, Path: "/v1/topology/whatif/export", Description: "export the tenant-scoped what-if evidence artifact"},
	}},
	"tenant": {Name: "tenant", Summary: "provider tenant lifecycle", Ops: map[string]apiOp{
		"list":     {Method: http.MethodGet, Path: "/provider/v1/tenants"},
		"create":   {Method: http.MethodPost, Path: "/provider/v1/tenants"},
		"update":   {Method: http.MethodPatch, Path: "/provider/v1/tenants/{id}", ArgName: "id"},
		"suspend":  {Method: http.MethodPost, Path: "/provider/v1/tenants/{id}/suspend", ArgName: "id"},
		"resume":   {Method: http.MethodPost, Path: "/provider/v1/tenants/{id}/resume", ArgName: "id"},
		"offboard": {Method: http.MethodPost, Path: "/provider/v1/tenants/{id}/offboard", ArgName: "id"},
		"erase":    {Method: http.MethodPost, Path: "/provider/v1/tenants/{id}/erase", ArgName: "id"},
	}},
}

var cliCoverageExceptions = []cliCoverage{
	{Method: http.MethodPost, Path: "/v1/prometheus/write", Command: "none-by-design", Reason: "Prometheus remote-write is a snappy/protobuf ingest endpoint; use Prometheus remote_write, not the JSON CLI."},
	{Method: http.MethodPost, Path: "/v1/flow-senders/work", Command: "none-by-design", Reason: "The flow collector asks which routers may send with a token scoped to flow.senders.collect; people keep the list with probectl flow-sender."},
	{Method: http.MethodPost, Path: "/v1/device-discovery/work", Command: "none-by-design", Reason: "The device collector pulls its own discovery scans with a token scoped to device.discovery.collect; people start and review scans with probectl device-discovery."},
	{Method: http.MethodPost, Path: "/v1/device-discovery/jobs/{id}/results", Command: "none-by-design", Reason: "The device collector reports what answered its scan; people read results with probectl device-discovery get."},
}

func cliImplementedCoverage() []cliCoverage {
	var out []cliCoverage
	out = append(out, specialCLICoverage()...)
	for _, spec := range surfaceCommands {
		for name, op := range spec.Ops {
			out = append(out, cliCoverage{
				Method:  op.Method,
				Path:    op.Path,
				Command: "probectl " + spec.Name + " " + name,
			})
		}
	}
	return out
}

func specialCLICoverage() []cliCoverage {
	return []cliCoverage{
		{Method: http.MethodGet, Path: "/v1/tests", Command: "probectl test list"},
		{Method: http.MethodPost, Path: "/v1/tests", Command: "probectl test create"},
		{Method: http.MethodGet, Path: "/v1/tests/{id}", Command: "probectl test get <id>"},
		{Method: http.MethodPut, Path: "/v1/tests/{id}", Command: "probectl test update <id>"},
		{Method: http.MethodDelete, Path: "/v1/tests/{id}", Command: "probectl test delete <id>"},
		{Method: http.MethodGet, Path: "/v1/tests/bundle", Command: "probectl test bundle"},
		{Method: http.MethodGet, Path: "/v1/tests/{id}/path", Command: "probectl test path <id>"},
		{Method: http.MethodPost, Path: "/v1/tests/{id}/path", Command: "probectl test path <id> --body"},
		{Method: http.MethodGet, Path: "/v1/tests/{id}/path/history", Command: "probectl test path-history <id>"},
		{Method: http.MethodGet, Path: "/v1/tests/{id}/path/vantages", Command: "probectl test path-vantages <id>"},
		{Method: http.MethodGet, Path: "/v1/tests/{id}/path/overlay", Command: "probectl test path-overlay <id>"},
		{Method: http.MethodPost, Path: "/v1/tests/{id}/runs", Command: "probectl test run <id> --body-file <file>"},
		{Method: http.MethodGet, Path: "/v1/test-runs/{id}", Command: "probectl test run-status <id>"},
		{Method: http.MethodGet, Path: "/v1/test-runs/{id}/events", Command: "probectl test run-events <id>"},
		{Method: http.MethodGet, Path: "/v1/agents", Command: "probectl agent list"},
		{Method: http.MethodPost, Path: "/v1/agents/enroll-tokens", Command: "probectl agent enroll-token"},
		{Method: http.MethodGet, Path: "/v1/agents/{id}", Command: "probectl agent get <id>"},
		{Method: http.MethodPatch, Path: "/v1/agents/{id}", Command: "probectl agent patch <id>"},
		{Method: http.MethodDelete, Path: "/v1/agents/{id}", Command: "probectl agent delete <id>"},
		{Method: http.MethodGet, Path: "/v1/agents/{id}/ci", Command: "probectl agent ci <id>"},
		{Method: http.MethodPost, Path: "/v1/agents/{id}/revoke", Command: "probectl agent revoke <id>"},
	}
}
