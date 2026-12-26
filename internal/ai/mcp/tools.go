// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"strings"

	"github.com/ctlplne/probectl/internal/auth"
)

// Tool is one MCP tool: its name, description, JSON-Schema input, the RBAC
// permission a caller must hold, and its invoke function (which calls the
// backend). The schemas are the documented contract.
type Tool struct {
	Name             string
	Description      string
	InputSchema      json.RawMessage
	Permission       string
	ExtraPermissions []string
	RequiresUser     bool
	Native           bool
	Query            bool
	Admit            NativeFlowAdmission
	Invoke           func(ctx context.Context, p *auth.Principal, args json.RawMessage) (any, error)
}

// writes reports whether the tool changes stored state. Such a tool runs inside
// the write fence.
func (t Tool) writes() bool { return writingTools[t.Name] }

// writingTools are the tools marked W in docs/mcp.md, and the four its text
// marks. The permission does not tell: a personal favorite needs none.
var writingTools = map[string]bool{
	"alert_dependency_clear":             true,
	"alert_dependency_set":               true,
	"alert_path_health_clear":            true,
	"alert_path_health_create":           true,
	"alert_path_health_set":              true,
	"alert_query_create":                 true,
	"alert_query_source_clear":           true,
	"alert_query_source_set":             true,
	"alert_seasonal_flow_create":         true,
	"alert_seasonal_source_clear":        true,
	"alert_seasonal_source_set":          true,
	"alert_tag_filter_clear":             true,
	"alert_tag_filter_set":               true,
	"bgp_routing_bindings_replace":       true,
	"capacity_agreement_create":          true,
	"capacity_agreement_delete":          true,
	"capacity_agreement_update":          true,
	"device_config_policy_publish":       true,
	"entity_context_create":              true,
	"entity_create":                      true,
	"entity_network_prefix_set":          true,
	"entity_path_context_assign":         true,
	"entity_source_assign":               true,
	"flow_filter_delete":                 true,
	"flow_filter_save":                   true,
	"flow_view_delete":                   true,
	"flow_view_favorite":                 true,
	"flow_view_save":                     true,
	"interface_role_override_reset":      true,
	"interface_role_override_set":        true,
	"interface_role_policy_set":          true,
	"nms_import_alert_apply":             true,
	"nms_import_export_page":             true,
	"nms_import_export_seal":             true,
	"nms_import_export_start":            true,
	"nms_import_inventory_sync":          true,
	"propose_remediation":                true,
	"prospect_engagement_convert":        true,
	"prospect_engagement_revoke_consent": true,
	"prospect_engagement_start":          true,
	"report_dashboard_import":            true,
	"report_dashboard_save":              true,
	"report_generate":                    true,
	"report_schedule_create":             true,
	"report_schedule_update":             true,
	"tag_assignment_write":               true,
	"tag_definition_write":               true,
	"tag_netbox_apply":                   true,
	"tag_rule_write":                     true,
}

// Permission keys gating each tool (mirror internal/ai + internal/control). The
// tenant boundary is enforced before any of these.
const (
	permTestRead           = "test.read"
	permEventsRead         = "events.read"
	permIncidentRead       = "incident.read"
	permAIQuery            = "ai.query"
	permRemediationPropose = "remediation.propose"
)

// buildTools returns the S25 read-only tool catalog. Other sprints append tools
// (security/cost/SLO/topology); write/remediation tools are deferred to S-EE5.
func buildTools(b Backend) []Tool {
	return []Tool{
		{
			Name:        "list_tests",
			Permission:  permTestRead,
			Description: "List a bounded prefix of synthetic tests/canaries configured in the caller's tenant, with limit and truncated metadata.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
			Invoke: func(ctx context.Context, p *auth.Principal, _ json.RawMessage) (any, error) {
				return b.ListTests(ctx, p)
			},
		},
		{
			Name:        "get_path",
			Permission:  permTestRead,
			Description: "Get the newest network path to a target (hops, per-hop loss/latency, MPLS), and from which other places there is one.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"target":{"type":"string","description":"host, IP, or URL the path was measured to, or the name or id of a test"},"from":{"type":"string","description":"the name of the agent that traced it, or control plane; without it the newest path of any place"}},"required":["target"],"additionalProperties":false}`),
			Invoke: func(ctx context.Context, p *auth.Principal, args json.RawMessage) (any, error) {
				var a struct {
					Target string `json:"target"`
					From   string `json:"from"`
				}
				if err := decodeArgs(args, &a); err != nil {
					return nil, err
				}
				if strings.TrimSpace(a.Target) == "" {
					return nil, argErr("target is required")
				}
				return b.GetPath(ctx, p, a.Target, a.From)
			},
		},
		{
			Name:        "get_bgp_events",
			Permission:  permEventsRead,
			Description: "Query recent BGP/routing events (announcements, withdrawals, possible hijacks) for a prefix.",
			// AI-07: only `prefix` actually filters BGP/change events (origin-AS
			// is not a field on those events), so the schema advertises just it.
			InputSchema: json.RawMessage(`{"type":"object","properties":{"prefix":{"type":"string","description":"CIDR to filter by"},"limit":{"type":"integer","minimum":1,"maximum":500}},"additionalProperties":false}`),
			Invoke: func(ctx context.Context, p *auth.Principal, args json.RawMessage) (any, error) {
				var a struct {
					Prefix string `json:"prefix"`
					Limit  int    `json:"limit"`
				}
				if err := decodeArgs(args, &a); err != nil {
					return nil, err
				}
				return b.GetBGPEvents(ctx, p, a.Prefix, a.Limit)
			},
		},
		{
			Name:        "query_flows",
			Permission:  permEventsRead,
			Description: "Query network flow/service-map records (eBPF) by source or destination.",
			// AI-07: `service` is not a flow-store dimension, so it is not
			// advertised; src and dst each pick the grouping and filter the rows.
			InputSchema: json.RawMessage(`{"type":"object","properties":{"src":{"type":"string"},"dst":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":500}},"additionalProperties":false}`),
			Invoke: func(ctx context.Context, p *auth.Principal, args json.RawMessage) (any, error) {
				var a struct {
					Src   string `json:"src"`
					Dst   string `json:"dst"`
					Limit int    `json:"limit"`
				}
				if err := decodeArgs(args, &a); err != nil {
					return nil, err
				}
				return b.QueryFlows(ctx, p, a.Src, a.Dst, a.Limit)
			},
		},
		{
			Name:        "get_incident",
			Permission:  permIncidentRead,
			Description: "Get one incident with its full cross-plane signal timeline.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","description":"incident id"}},"required":["id"],"additionalProperties":false}`),
			Invoke: func(ctx context.Context, p *auth.Principal, args json.RawMessage) (any, error) {
				id, err := idArg(args)
				if err != nil {
					return nil, err
				}
				return b.GetIncident(ctx, p, id)
			},
		},
		{
			Name:        "correlate_incident",
			Permission:  permIncidentRead,
			Description: "Summarize an incident's cross-plane correlation: which planes contributed and the signal timeline.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","description":"incident id"}},"required":["id"],"additionalProperties":false}`),
			Invoke: func(ctx context.Context, p *auth.Principal, args json.RawMessage) (any, error) {
				id, err := idArg(args)
				if err != nil {
					return nil, err
				}
				return b.CorrelateIncident(ctx, p, id)
			},
		},
		{
			Name:        "explain_degradation",
			Permission:  permAIQuery,
			Description: "Run root-cause analysis on a natural-language question (\"why is X slow for Y?\"), returning a cited, RBAC+ABAC-scoped root cause.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"question":{"type":"string"},"subject":{"type":"object","additionalProperties":{"type":"string"},"description":"optional subject pins: target, prefix, node"}},"required":["question"],"additionalProperties":false}`),
			Invoke: func(ctx context.Context, p *auth.Principal, args json.RawMessage) (any, error) {
				var a struct {
					Question string            `json:"question"`
					Subject  map[string]string `json:"subject"`
				}
				if err := decodeArgs(args, &a); err != nil {
					return nil, err
				}
				if strings.TrimSpace(a.Question) == "" {
					return nil, argErr("question is required")
				}
				return b.ExplainDegradation(ctx, p, a.Question, a.Subject)
			},
		},
		{
			Name:        "propose_remediation",
			Permission:  permRemediationPropose,
			Description: "PROPOSE a network remediation (a SUGGESTION grounded in RCA/topology) for a human to review. This is PROPOSAL-ONLY: it creates a proposed suggestion — probectl never executes it and this tool can NEVER approve or act. A human must approve it via the authenticated UI. kind: reroute_suggestion | traffic_shift_suggestion | open_ticket | trustctl_renewal.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"kind":{"type":"string","enum":["reroute_suggestion","traffic_shift_suggestion","open_ticket","trustctl_renewal"]},"title":{"type":"string"},"rationale":{"type":"string"},"target":{"type":"string","description":"the affected topology element, e.g. hop:10.0.0.1"},"incident_id":{"type":"string"}},"required":["kind","title"],"additionalProperties":false}`),
			Invoke: func(ctx context.Context, p *auth.Principal, args json.RawMessage) (any, error) {
				var a struct {
					Kind, Title, Rationale, Target, IncidentID string
				}
				var raw struct {
					Kind       string `json:"kind"`
					Title      string `json:"title"`
					Rationale  string `json:"rationale"`
					Target     string `json:"target"`
					IncidentID string `json:"incident_id"`
				}
				if err := decodeArgs(args, &raw); err != nil {
					return nil, err
				}
				a.Kind, a.Title, a.Rationale, a.Target, a.IncidentID = raw.Kind, raw.Title, raw.Rationale, raw.Target, raw.IncidentID
				return b.ProposeRemediation(ctx, p, a.Kind, a.Title, a.Rationale, a.Target, a.IncidentID)
			},
		},
	}
}

// decodeArgs refuses a field the tool does not have, as its schema says. A
// misspelled filter would otherwise be dropped and the answer read as filtered.
func decodeArgs(raw json.RawMessage, dst any) error {
	if len(raw) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return argErr(whatIsWrong(err))
	}
	return nil
}

var unknownArgument = regexp.MustCompile(`^json: unknown field "([A-Za-z0-9_]{1,64})"$`)

// whatIsWrong names the argument that cannot be read, and never repeats its value.
func whatIsWrong(err error) string {
	if wrongType, ok := errors.AsType[*json.UnmarshalTypeError](err); ok && wrongType.Field != "" {
		switch wrongType.Type.Kind() {
		case reflect.String:
			return wrongType.Field + " must be a string"
		case reflect.Int, reflect.Int64:
			return wrongType.Field + " must be a whole number"
		case reflect.Bool:
			return wrongType.Field + " must be true or false"
		default:
			return wrongType.Field + " must be as the tool's schema says"
		}
	}
	if found := unknownArgument.FindStringSubmatch(err.Error()); found != nil {
		return "the tool has no argument " + found[1]
	}
	return "the arguments must be one JSON object that fits the tool's schema"
}

func idArg(raw json.RawMessage) (string, error) {
	var a struct {
		ID string `json:"id"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	if strings.TrimSpace(a.ID) == "" {
		return "", argErr("id is required")
	}
	return a.ID, nil
}

// argumentError says what is wrong with the arguments of a call, so that the caller can correct them. It names an
// argument and never repeats a value, and it never holds what a source said.
type argumentError string

func (e argumentError) Error() string { return "invalid arguments: " + string(e) }

// Is lets errors.Is find each of them.
func (argumentError) Is(target error) bool { return target == errArguments }

var errArguments = errors.New("invalid arguments")

func argErr(msg string) error { return argumentError(msg) }
