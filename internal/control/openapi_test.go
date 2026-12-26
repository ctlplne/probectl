// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/logging"
)

var openAPIVerbs = map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true}

type openAPIDoc struct {
	Paths map[string]map[string]json.RawMessage `json:"paths"`
}

func parseOpenAPIDoc(t *testing.T) openAPIDoc {
	t.Helper()
	var doc openAPIDoc
	if err := json.Unmarshal(openapiJSON, &doc); err != nil {
		t.Fatalf("parse openapi.json: %v", err)
	}
	return doc
}

func TestBGPVisibilityHistoryDocumentsMalformedLimit(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/v1/bgp/visibility/id?limit=invalid", nil)
	if _, err := intParam(request, "limit", 100); err == nil {
		t.Fatal("malformed visibility limit was accepted")
	} else {
		var domain *apierror.Error
		if !errors.As(err, &domain) || domain.Kind != apierror.KindBadRequest {
			t.Fatalf("malformed visibility limit error = %v, want HTTP 400 category", err)
		}
	}
	doc := parseOpenAPIDoc(t)
	var operation struct {
		Responses map[string]json.RawMessage `json:"responses"`
	}
	if err := json.Unmarshal(doc.Paths["/v1/bgp/visibility/{id}"]["get"], &operation); err != nil {
		t.Fatal(err)
	}
	if _, ok := operation.Responses["400"]; !ok {
		t.Fatal("GET BGP visibility history omits the malformed-limit HTTP 400 response")
	}
}

type lifecycleExtension struct {
	Stage        string `json:"stage"`
	DeprecatedAt string `json:"deprecated_at"`
	Sunset       string `json:"sunset"`
	LTSUntil     string `json:"lts_until"`
	Replacement  string `json:"replacement"`
	Policy       string `json:"policy"`
}

type paginationExtension struct {
	Mode             string `json:"mode"`
	CursorParam      string `json:"cursor_param"`
	LimitParam       string `json:"limit_param"`
	NextCursor       string `json:"next_cursor"`
	MaxLimit         int    `json:"max_limit"`
	MaxItems         int    `json:"max_items"`
	Reason           string `json:"reason"`
	ResourceAdmitted bool   `json:"resource_admitted"`
}

type openAPIParameter struct {
	Ref      string `json:"$ref"`
	Name     string `json:"name"`
	In       string `json:"in"`
	Required bool   `json:"required"`
	Schema   struct {
		Type    openAPIType     `json:"type"`
		Minimum float64         `json:"minimum"`
		Maximum float64         `json:"maximum"`
		Default json.RawMessage `json:"default"`
	} `json:"schema"`
}

type openAPISchema struct {
	Ref        string                   `json:"$ref"`
	Type       any                      `json:"type"`
	Enum       json.RawMessage          `json:"enum"`
	Properties map[string]openAPISchema `json:"properties"`
}

type openAPIResponse struct {
	Content map[string]struct {
		Schema openAPISchema `json:"schema"`
	} `json:"content"`
}

type openAPIType string

func (typ *openAPIType) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*typ = openAPIType(single)
		return nil
	}
	var union []string
	if err := json.Unmarshal(data, &union); err != nil {
		return err
	}
	for _, item := range union {
		if item != "null" {
			*typ = openAPIType(item)
			return nil
		}
	}
	*typ = ""
	return nil
}

type openAPIOperation struct {
	OperationID string                     `json:"operationId"`
	Deprecated  bool                       `json:"deprecated"`
	Lifecycle   *lifecycleExtension        `json:"x-probectl-lifecycle"`
	Pagination  *paginationExtension       `json:"x-probectl-pagination"`
	Parameters  []openAPIParameter         `json:"parameters"`
	Responses   map[string]openAPIResponse `json:"responses"`
}

func parseOperation(t *testing.T, raw json.RawMessage) openAPIOperation {
	t.Helper()
	var op openAPIOperation
	if err := json.Unmarshal(raw, &op); err != nil {
		t.Fatalf("parse openapi operation: %v", err)
	}
	return op
}

func TestOpenAPIErrorCodeRegistry(t *testing.T) {
	var spec struct {
		Components struct {
			Schemas map[string]openAPISchema `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openapiJSON, &spec); err != nil {
		t.Fatalf("parse openapi.json: %v", err)
	}
	codeSchema, ok := spec.Components.Schemas["ErrorCode"]
	if !ok {
		t.Fatal("OpenAPI is missing components.schemas.ErrorCode")
	}
	if openAPISchemaType(codeSchema) != "string" {
		t.Fatalf("ErrorCode type = %v, want string", codeSchema.Type)
	}
	var codeEnum []string
	if err := json.Unmarshal(codeSchema.Enum, &codeEnum); err != nil {
		t.Fatalf("ErrorCode enum must contain only strings: %v", err)
	}
	if got, want := codeEnum, apierror.RegisteredCodes(); !sameStrings(got, want) {
		t.Fatalf("ErrorCode enum drifted:\ngot  %v\nwant %v", got, want)
	}
	detailSchema := spec.Components.Schemas["ErrorDetail"]
	detailCodeRef := detailSchema.Properties["code"].Ref
	if detailCodeRef != "#/components/schemas/ErrorCode" {
		t.Fatalf("ErrorDetail.code ref = %q, want ErrorCode", detailCodeRef)
	}
	errorSchema := spec.Components.Schemas["Error"]
	detailRef := errorSchema.Properties["error"].Ref
	if detailRef != "#/components/schemas/ErrorDetail" {
		t.Fatalf("Error.error ref = %q, want ErrorDetail", detailRef)
	}
}

func openAPISchemaType(schema openAPISchema) string {
	switch t := schema.Type.(type) {
	case string:
		return t
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok && s != "null" {
				return s
			}
		}
	}
	return ""
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestOpenAPITypeAcceptsNullableUnion(t *testing.T) {
	var schema struct {
		Type openAPIType `json:"type"`
	}
	if err := json.Unmarshal([]byte(`{"type":["string","null"]}`), &schema); err != nil {
		t.Fatalf("parse nullable union type: %v", err)
	}
	if schema.Type != "string" {
		t.Fatalf("nullable union type = %q, want string", schema.Type)
	}
}

// TestOpenAPIMatchesRoutes upholds "no undocumented routes" (CONTRIBUTING.md) for
// the WHOLE served surface, not just /v1:
//
//   - the registered /v1 routes must exactly equal the /v1 operations documented in
//     openapi.json — neither an undocumented handler nor a documented-but-missing
//     route may exist (the route table, apiRoutes, is the single source of truth); and
//   - every NON-/v1 surface mounted on the router (auth, enroll, ingest, SCIM,
//     metrics, provider, ...) must be documented in a published spec or listed in the
//     reasoned allowlist (INV-04 / ARCH-013). A route must not be invisible to this
//     gate merely because it is mounted off /v1.
func TestOpenAPIMatchesRoutes(t *testing.T) {
	for _, mismatch := range routeSpecMismatches(registeredRouteOps(testServer(nil).apiRoutes()), documentedV1Ops(t)) {
		t.Error(mismatch)
	}
	for _, undoc := range undocumentedServedSurfaces(servedNonV1Surfaces(t), openapiPaths(t), nonV1ExcludedExact, nonV1ExcludedPrefix) {
		t.Errorf("served surface %q is neither documented in a published spec nor in the reasoned allowlist (INV-04 / ARCH-013: no undocumented routes)", undoc)
	}
}

func registeredRouteOps(routes []apiRoute) map[string]bool {
	registered := map[string]bool{}
	for _, rt := range routes {
		registered[rt.Method+" "+rt.Pattern] = true
	}
	return registered
}

func documentedV1Ops(t *testing.T) map[string]bool {
	t.Helper()
	doc := parseOpenAPIDoc(t)
	documented := map[string]bool{}
	for path, ops := range doc.Paths {
		if !strings.HasPrefix(path, "/v1/") {
			continue
		}
		for verb := range ops {
			if openAPIVerbs[verb] {
				documented[strings.ToUpper(verb)+" "+path] = true
			}
		}
	}
	return documented
}

func routeSpecMismatches(registered, documented map[string]bool) []string {
	var mismatches []string
	for r := range registered {
		if !documented[r] {
			mismatches = append(mismatches, fmt.Sprintf("route %q is registered but not documented in openapi.json", r))
		}
	}
	for d := range documented {
		if !registered[d] {
			mismatches = append(mismatches, fmt.Sprintf("operation %q is documented but has no registered route", d))
		}
	}
	sort.Strings(mismatches)
	return mismatches
}

func TestOpenAPIGateCatchesPlantedRouteAndSpecDrift(t *testing.T) {
	registered := registeredRouteOps(testServer(nil).apiRoutes())
	documented := documentedV1Ops(t)
	registered["GET /v1/__planted_route_drift"] = true
	documented["POST /v1/__planted_spec_drift"] = true

	joined := strings.Join(routeSpecMismatches(registered, documented), "\n")
	if !strings.Contains(joined, `route "GET /v1/__planted_route_drift" is registered but not documented`) {
		t.Fatalf("planted undocumented route drift was not detected:\n%s", joined)
	}
	if !strings.Contains(joined, `operation "POST /v1/__planted_spec_drift" is documented but has no registered route`) {
		t.Fatalf("planted documented phantom drift was not detected:\n%s", joined)
	}
}

// TestOpenAPIGateCatchesPlantedNonV1Route is the INV-04 regression proof. The
// non-/v1 half of TestOpenAPIMatchesRoutes makes the gate reach past /v1; before it,
// a route mounted off /v1 with no spec entry slipped through this gate unseen (only
// the sibling route_coverage gate caught it). This plants a bogus non-/v1 surface
// through the SAME production checker the gate runs and asserts it is flagged — and
// that a surface under a reasoned allowlist prefix is NOT, so the gate can never be
// "passed" by widening the allowlist. Reverting undocumentedServedSurfaces to the
// pre-fix /v1-only behavior (or dropping the non-/v1 block from the gate) lets the
// planted route slip through and reddens this test.
func TestOpenAPIGateCatchesPlantedNonV1Route(t *testing.T) {
	documented := openapiPaths(t)

	// A bogus surface mounted off /v1, documented in no spec and under no reasoned
	// allowlist prefix: exactly the defect the old /v1-only gate missed.
	const planted = "GET /zzz-undocumented"
	if got := undocumentedServedSurfaces([]string{planted}, documented, nonV1ExcludedExact, nonV1ExcludedPrefix); !slices.Contains(got, planted) {
		t.Fatalf("planted undocumented non-/v1 route %q was not flagged (INV-04 regression): %v", planted, got)
	}

	// A surface UNDER the reasoned /scim/v2/ prefix is intentionally allowed: the
	// gate must catch genuinely undocumented routes, not pass by allowlist-widening.
	if under := undocumentedServedSurfaces([]string{"GET /scim/v2/__probe"}, documented, nonV1ExcludedExact, nonV1ExcludedPrefix); len(under) != 0 {
		t.Fatalf("surface under a reasoned allowlist prefix should not be flagged: %v", under)
	}

	// Sanity: the live non-/v1 surface set is clean under the same checker, so the
	// gate's green state reflects a real contract rather than a vacuous one.
	if undoc := undocumentedServedSurfaces(servedNonV1Surfaces(t), documented, nonV1ExcludedExact, nonV1ExcludedPrefix); len(undoc) != 0 {
		t.Fatalf("live non-/v1 surfaces are undocumented and unexcluded: %v", undoc)
	}
}

// docResponseProps returns the documented {property: openapi-type} map for a
// GET operation's 200 application/json response (SCHEMA-005).
func docResponseProps(t *testing.T, path string) map[string]string {
	t.Helper()
	doc := parseOpenAPIDoc(t)
	raw, ok := doc.Paths[path]["get"]
	if !ok {
		t.Fatalf("no GET %s in openapi.json", path)
	}
	var op struct {
		Responses map[string]struct {
			Content map[string]struct {
				Schema struct {
					Properties map[string]struct {
						Type string `json:"type"`
					} `json:"properties"`
				} `json:"schema"`
			} `json:"content"`
		} `json:"responses"`
	}
	if err := json.Unmarshal(raw, &op); err != nil {
		t.Fatalf("parse GET %s op: %v", path, err)
	}
	props := op.Responses["200"].Content["application/json"].Schema.Properties
	out := map[string]string{}
	for name, p := range props {
		out[name] = p.Type
	}
	if len(out) == 0 {
		t.Fatalf("GET %s documents no response properties", path)
	}
	return out
}

// TestDeprecatedOperationsDeclareLifecycle: SCHEMA-005. Any deprecated OpenAPI
// operation must carry the probectl lifecycle extension with concrete dates and
// a replacement. This turns "we have /v1" into a machine-readable retirement
// contract rather than a prose-only promise.
func TestDeprecatedOperationsDeclareLifecycle(t *testing.T) {
	doc := parseOpenAPIDoc(t)
	deprecated := 0
	for path, ops := range doc.Paths {
		for verb, raw := range ops {
			if !openAPIVerbs[verb] {
				continue
			}
			op := parseOperation(t, raw)
			if !op.Deprecated {
				continue
			}
			deprecated++
			if op.Lifecycle == nil {
				t.Fatalf("%s %s is deprecated but has no x-probectl-lifecycle", strings.ToUpper(verb), path)
			}
			lc := *op.Lifecycle
			if lc.Stage != "deprecated" || lc.Replacement == "" || lc.Policy == "" {
				t.Fatalf("%s %s lifecycle is incomplete: %+v", strings.ToUpper(verb), path, lc)
			}
			runtime, ok := apiLifecycleFor(strings.ToUpper(verb), path)
			if !ok {
				t.Fatalf("%s %s is deprecated in OpenAPI but has no runtime lifecycle headers", strings.ToUpper(verb), path)
			}
			if lc.DeprecatedAt != runtime.DeprecatedAt || lc.Sunset != runtime.Sunset || lc.LTSUntil != runtime.LTSUntil ||
				lc.Replacement != runtime.ReplacementMethod+" "+runtime.ReplacementPath {
				t.Fatalf("%s %s OpenAPI lifecycle does not match runtime lifecycle: openapi=%+v runtime=%+v", strings.ToUpper(verb), path, lc, runtime)
			}
			deprecatedAt := parseLifecycleDate(t, lc.DeprecatedAt, "deprecated_at")
			sunset := parseLifecycleDate(t, lc.Sunset, "sunset")
			ltsUntil := parseLifecycleDate(t, lc.LTSUntil, "lts_until")
			if sunset.Before(deprecatedAt) || ltsUntil.Before(sunset) {
				t.Fatalf("%s %s lifecycle dates out of order: %+v", strings.ToUpper(verb), path, lc)
			}
		}
	}
	if deprecated == 0 {
		t.Fatal("no deprecated OpenAPI operations carry lifecycle metadata")
	}
}

func parseLifecycleDate(t *testing.T, value, field string) time.Time {
	t.Helper()
	out, err := time.Parse(apiLifecycleDateLayout, value)
	if err != nil {
		t.Fatalf("%s is not YYYY-MM-DD: %q", field, value)
	}
	return out
}

func TestDeprecatedRouteLifecycleHeaders(t *testing.T) {
	cfg := &config.Config{HTTPAddr: ":0", AuthMode: "oidc"}
	srv := New(cfg, logging.New(io.Discard, "error", "json"), fakePinger{}, nil, nil, nil)
	rec := do(srv, http.MethodDelete, "/v1/agents/agent-1")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("deprecated unauthenticated route = %d, want 401", rec.Code)
	}
	if got, want := rec.Header().Get("Deprecation"), structuredDate(deleteAgentLifecycle.DeprecatedAt); got != want {
		t.Fatalf("Deprecation = %q, want %q", got, want)
	}
	if got, want := rec.Header().Get("Sunset"), httpDate(deleteAgentLifecycle.Sunset); got != want {
		t.Fatalf("Sunset = %q, want %q", got, want)
	}
	if got, want := rec.Header().Get("X-Probectl-API-Replacement"), deleteAgentLifecycle.ReplacementMethod+" "+deleteAgentLifecycle.ReplacementPath; got != want {
		t.Fatalf("replacement header = %q, want %q", got, want)
	}
	if got := rec.Header().Get("X-Probectl-API-LTS-Until"); got != deleteAgentLifecycle.LTSUntil {
		t.Fatalf("lts header = %q, want %q", got, deleteAgentLifecycle.LTSUntil)
	}
	link := strings.Join(rec.Header().Values("Link"), ",")
	if !strings.Contains(link, `rel="successor-version"`) || !strings.Contains(link, "/openapi.json") {
		t.Fatalf("Link headers missing successor/openapi lifecycle entries: %q", link)
	}
}

func TestOpenAPIAgentPaginationContract(t *testing.T) {
	var spec struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					Type        openAPIType `json:"type"`
					Description string      `json:"description"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openapiJSON, &spec); err != nil {
		t.Fatalf("parse openapi.json: %v", err)
	}

	var op struct {
		Parameters []struct {
			Ref         string `json:"$ref"`
			Name        string `json:"name"`
			In          string `json:"in"`
			Description string `json:"description"`
			Schema      struct {
				Type    openAPIType `json:"type"`
				Minimum float64     `json:"minimum"`
				Maximum float64     `json:"maximum"`
				Default float64     `json:"default"`
			} `json:"schema"`
		} `json:"parameters"`
	}
	if err := json.Unmarshal(spec.Paths["/v1/agents"]["get"], &op); err != nil {
		t.Fatalf("parse GET /v1/agents operation: %v", err)
	}

	params := map[string]struct {
		In          string
		Type        openAPIType
		Description string
		Minimum     float64
		Maximum     float64
		Default     float64
	}{}
	for _, p := range op.Parameters {
		if p.Name == "" {
			continue // TenantHeader is a shared $ref.
		}
		params[p.Name] = struct {
			In          string
			Type        openAPIType
			Description string
			Minimum     float64
			Maximum     float64
			Default     float64
		}{In: p.In, Type: p.Schema.Type, Description: p.Description, Minimum: p.Schema.Minimum, Maximum: p.Schema.Maximum, Default: p.Schema.Default}
	}

	after, ok := params["after"]
	if !ok {
		t.Fatal("GET /v1/agents is missing after query parameter (UX-003)")
	}
	if after.In != "query" || after.Type != "string" || !strings.Contains(after.Description, "next_cursor") {
		t.Fatalf("GET /v1/agents after parameter drifted: %+v", after)
	}
	limit, ok := params["limit"]
	if !ok {
		t.Fatal("GET /v1/agents is missing limit query parameter (UX-003)")
	}
	if limit.In != "query" || limit.Type != "integer" || limit.Minimum != 1 || limit.Maximum != 1000 || limit.Default != 200 {
		t.Fatalf("GET /v1/agents limit parameter drifted: %+v", limit)
	}

	next, ok := spec.Components.Schemas["AgentList"].Properties["next_cursor"]
	if !ok {
		t.Fatal("AgentList is missing next_cursor (UX-003)")
	}
	if next.Type != "string" || !strings.Contains(next.Description, "Cursor for the next page") {
		t.Fatalf("AgentList.next_cursor drifted: %+v", next)
	}
}

func TestOpenAPIRolloutPathParameters(t *testing.T) {
	doc := parseOpenAPIDoc(t)
	cases := map[string]string{
		"/v1/rollouts/{id}":         "get",
		"/v1/rollouts/{id}/advance": "post",
		"/v1/rollouts/{id}/verify":  "post",
		"/v1/rollouts/{id}/halt":    "post",
		"/v1/rollouts/{id}/resume":  "post",
	}
	for path, method := range cases {
		raw := doc.Paths[path][method]
		op := parseOperation(t, raw)
		var found bool
		for _, p := range op.Parameters {
			if p.Name != "id" {
				continue
			}
			found = true
			if p.In != "path" || !p.Required || p.Schema.Type != "string" {
				t.Fatalf("%s %s id parameter = %+v, want required string path parameter", strings.ToUpper(method), path, p)
			}
		}
		if !found {
			t.Fatalf("%s %s is missing the rollout id path parameter", strings.ToUpper(method), path)
		}
	}
}

var collectionPaginationContracts = map[string]string{
	"/v1/explorer/flow-filters":                        "cursor",
	"/v1/explorer/flow-views":                          "cursor",
	"/v1/explorer/schema":                              "bounded",
	"/v1/tests":                                        "cursor",
	"/v1/agents":                                       "cursor",
	"/v1/audit":                                        "cursor",
	"/v1/alerts":                                       "bounded",
	"/v1/egress-allowlist":                             "bounded",
	"/v1/threat/mutes":                                 "bounded",
	"/v1/device-discovery/jobs":                        "bounded",
	"/v1/slos/definitions":                             "bounded",
	"/v1/compliance/policies":                          "bounded",
	"/v1/device-discovery/collectors":                  "bounded",
	"/v1/device-discovery/devices":                     "bounded",
	"/v1/custom-dashboards":                            "bounded",
	"/v1/tests/{id}/path/vantages":                     "bounded",
	"/v1/tests/{id}/path/overlay":                      "bounded",
	"/v1/alerts/active":                                "bounded",
	"/v1/alerts/maintenance":                           "bounded",
	"/v1/alerts/{id}/evaluations":                      "bounded",
	"/v1/incidents":                                    "bounded",
	"/v1/changes":                                      "cursor",
	"/v1/bgp/events":                                   "bounded",
	"/v1/bgp/visibility":                               "bounded",
	"/v1/bgp/routers":                                  "bounded",
	"/v1/bgp/routes":                                   "bounded",
	"/v1/public-data":                                  "bounded",
	"/v1/opendata/networks":                            "bounded",
	"/v1/flows/peering-candidates":                     "bounded",
	"/v1/bgp/visibility/{id}":                          "cursor",
	"/v1/bgp/sessions/{router_id}":                     "cursor",
	"/v1/bgp/visibility/{id}/paths":                    "cursor",
	"/v1/entities":                                     "cursor",
	"/v1/entities/{id}/evidence":                       "cursor",
	"/v1/entities/{id}/links":                          "cursor",
	"/v1/entity-contexts":                              "cursor",
	"/v1/tags":                                         "bounded",
	"/v1/entity-contexts/{context_id}/tag-rules":       "cursor",
	"/v1/entity-contexts/{context_id}/tag-assignments": "cursor",
	"/v1/entity-contexts/{context_id}/resolved-tags":   "bounded",
	"/v1/nms-imports/poll-proposals":                   "cursor",
	"/v1/nms-imports/{id}/rows":                        "cursor",
	"/v1/nms-imports/{id}/dry-run":                     "cursor",
	"/v1/entities/resolve":                             "bounded",
	"/v1/devices":                                      "bounded",
	"/v1/device/identity-conflicts":                    "bounded",
	"/v1/device/neighbors":                             "bounded",
	"/v1/device/collection-outcomes":                   "bounded",
	"/v1/device/metrics":                               "bounded",
	"/v1/device/interface-outlook":                     "bounded",
	"/v1/device/physical-inventory":                    "bounded",
	"/v1/device/syslog":                                "bounded",
	"/v1/device/syslog/patterns":                       "bounded",
	"/v1/device/traps":                                 "bounded",
	"/v1/device/configs":                               "bounded",
	"/v1/ebpf/service-map":                             "bounded",
	"/v1/incidents/{id}/changes":                       "bounded",
	"/v1/incidents/{id}/journal":                       "bounded",
	"/v1/tests/{id}/path/history":                      "bounded",
	"/v1/abac/policies":                                "bounded",
	"/v1/directory/scim-tokens":                        "bounded",
	"/v1/directory/users":                              "cursor",
	"/v1/directory/roles":                              "cursor",
	"/v1/flows/top":                                    "bounded",
	"/v1/flows/capacity":                               "bounded",
	"/v1/flows/capacity/agreements":                    "cursor",
	"/v1/flows/capacity/agreements/{id}/revisions":     "cursor",
	"/v1/flows/anomalies":                              "bounded",
	"/v1/flows/ingest-quality":                         "bounded",
	"/v1/flow-senders":                                 "bounded",
	"/v1/notification-channels":                        "bounded",
	"/v1/cost/links":                                   "bounded",
	"/v1/topology":                                     "bounded",
	"/v1/slos":                                         "bounded",
	"/v1/outages":                                      "bounded",
	"/v1/rum":                                          "bounded",
	"/v1/compliance":                                   "bounded",
	"/v1/tls/posture":                                  "bounded",
	"/v1/threat/detections":                            "bounded",
	"/v1/threat/rules":                                 "bounded",
	"/v1/endpoints":                                    "bounded",
	"/v1/inventory/views":                              "bounded",
	"/v1/results/latest":                               "bounded",
	"/v1/results/history":                              "bounded",
	"/v1/coverage/vantages":                            "bounded",
	"/v1/coverage/debt":                                "bounded",
	"/v1/otlp/traces":                                  "bounded",
	"/v1/otlp/logs":                                    "bounded",
	"/v1/otlp-tokens":                                  "bounded",
	"/v1/rollouts":                                     "bounded",
	"/v1/remediation/proposals":                        "bounded",
	"/v1/remediation/rtbh-templates":                   "bounded",
	"/v1/dashboards":                                   "bounded",
	"/v1/dashboard-report-schedules":                   "bounded",
	"/v1/dashboard-report-artifacts":                   "cursor",
}

// TestOpenAPICollectionPaginationContract is PRODUCT-009's guardrail. Every
// collection-like GET has to either expose the shared cursor shape or document a
// bounded snapshot/top-N contract with explicit row or resource admission. That keeps high-cardinality
// telemetry views from becoming accidental unbounded dumps.
func TestOpenAPICollectionPaginationContract(t *testing.T) {
	var spec struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]openAPISchema `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openapiJSON, &spec); err != nil {
		t.Fatalf("parse openapi.json: %v", err)
	}

	for path, wantMode := range collectionPaginationContracts {
		ops, ok := spec.Paths[path]
		if !ok {
			t.Fatalf("collection registry references missing path %s", path)
		}
		raw, ok := ops["get"]
		if !ok {
			t.Fatalf("collection registry references %s without GET operation", path)
		}
		op := parseOperation(t, raw)
		if op.Pagination == nil {
			t.Fatalf("GET %s is collection-like but lacks x-probectl-pagination", path)
		}
		pg := *op.Pagination
		if pg.Mode != wantMode {
			t.Fatalf("GET %s pagination mode = %q, want %q", path, pg.Mode, wantMode)
		}
		switch pg.Mode {
		case "cursor":
			assertCursorPagination(t, path, op, spec.Components.Schemas)
		case "bounded":
			assertBoundedPagination(t, path, op)
		default:
			t.Fatalf("GET %s has unknown pagination mode %q", path, pg.Mode)
		}
	}

	for path, ops := range spec.Paths {
		if !strings.HasPrefix(path, "/v1/") {
			continue
		}
		raw, ok := ops["get"]
		if !ok {
			continue
		}
		op := parseOperation(t, raw)
		if op.Pagination == nil && strings.HasPrefix(op.OperationID, "list") {
			t.Errorf("GET %s (%s) is list-like but is missing from the collection pagination registry", path, op.OperationID)
		}
		if op.Pagination != nil {
			if _, ok := collectionPaginationContracts[path]; !ok {
				t.Errorf("GET %s declares x-probectl-pagination but is missing from the collection pagination registry", path)
			}
		}
	}
}

// This bounded read accepts a reference array, so it uses POST rather than a
// GET collection. Keep its cost contract required without weakening the GET
// collection registry or treating it as a metadata mutation.
func TestOpenAPITestTagContextBoundedReadContract(t *testing.T) {
	const path = "/v1/tags/tests/resolve"
	doc := parseOpenAPIDoc(t)
	op := parseOperation(t, doc.Paths[path]["post"])
	if op.Pagination == nil || op.Pagination.Mode != "bounded" {
		t.Fatal("test tag POST read must declare its bounded snapshot contract")
	}
	assertBoundedPagination(t, path, op)
}

func assertCursorPagination(t *testing.T, path string, op openAPIOperation, schemas map[string]openAPISchema) {
	t.Helper()
	pg := *op.Pagination
	if pg.CursorParam == "" || pg.LimitParam == "" || pg.NextCursor == "" || (!pg.ResourceAdmitted && pg.MaxLimit <= 0) {
		t.Fatalf("GET %s cursor pagination is incomplete: %+v", path, pg)
	}
	params := queryParams(op.Parameters)
	cursor, ok := params[pg.CursorParam]
	if !ok || cursor.In != "query" {
		t.Fatalf("GET %s cursor_param %q is not a query parameter", path, pg.CursorParam)
	}
	limit, ok := params[pg.LimitParam]
	if !ok || limit.In != "query" {
		t.Fatalf("GET %s limit_param %q is not a query parameter", path, pg.LimitParam)
	}
	if pg.ResourceAdmitted && (pg.MaxLimit != 0 || limit.Schema.Maximum != 0 || strings.TrimSpace(pg.Reason) == "") {
		t.Fatalf("GET %s resource-admitted pages require a complete-page admission reason and no fixed row ceiling", path)
	}
	if limit.Schema.Type != "integer" || limit.Schema.Minimum < 1 || (!pg.ResourceAdmitted && int(limit.Schema.Maximum) != pg.MaxLimit) {
		t.Fatalf("GET %s limit parameter must be integer min=1 max=%d, got %+v", path, pg.MaxLimit, limit.Schema)
	}
	schema := resolveSchema(responseSchema(t, path, op), schemas)
	if _, ok := schema.Properties[pg.NextCursor]; !ok {
		t.Fatalf("GET %s response schema is missing next cursor field %q", path, pg.NextCursor)
	}
}

func assertBoundedPagination(t *testing.T, path string, op openAPIOperation) {
	t.Helper()
	pg := *op.Pagination
	if pg.MaxItems <= 0 && !pg.ResourceAdmitted || strings.TrimSpace(pg.Reason) == "" {
		t.Fatalf("GET %s bounded pagination must declare a row or resource admission and reason: %+v", path, pg)
	}
	if pg.LimitParam == "" {
		return
	}
	limit, ok := queryParams(op.Parameters)[pg.LimitParam]
	if !ok || limit.In != "query" {
		t.Fatalf("GET %s limit_param %q is not a query parameter", path, pg.LimitParam)
	}
	if limit.Schema.Type != "integer" || limit.Schema.Minimum < 1 {
		t.Fatalf("GET %s bounded limit must be an integer with minimum 1, got %+v", path, limit.Schema)
	}
	if pg.MaxItems <= 0 && limit.Schema.Maximum > 0 {
		t.Fatalf("GET %s resource-admitted collection declares an unrelated fixed row ceiling", path)
	}
	if pg.MaxItems > 0 && limit.Schema.Maximum > 0 && int(limit.Schema.Maximum) > pg.MaxItems {
		t.Fatalf("GET %s limit maximum %v exceeds documented max_items %d", path, limit.Schema.Maximum, pg.MaxItems)
	}
}

func queryParams(params []openAPIParameter) map[string]openAPIParameter {
	out := map[string]openAPIParameter{}
	for _, p := range params {
		if p.Name != "" && p.In == "query" {
			out[p.Name] = p
		}
	}
	return out
}

func responseSchema(t *testing.T, path string, op openAPIOperation) openAPISchema {
	t.Helper()
	resp, ok := op.Responses["200"]
	if !ok {
		t.Fatalf("GET %s has no 200 response", path)
	}
	content, ok := resp.Content["application/json"]
	if !ok {
		t.Fatalf("GET %s has no application/json 200 response", path)
	}
	return content.Schema
}

func resolveSchema(schema openAPISchema, schemas map[string]openAPISchema) openAPISchema {
	const prefix = "#/components/schemas/"
	if !strings.HasPrefix(schema.Ref, prefix) {
		return schema
	}
	name := strings.TrimPrefix(schema.Ref, prefix)
	if resolved, ok := schemas[name]; ok {
		return resolved
	}
	return schema
}

// jsonType maps a decoded JSON value to its OpenAPI type name.
func jsonType(v any) string {
	switch v.(type) {
	case bool:
		return "boolean"
	case float64:
		return "integer" // also matches "number"; editions uses integer
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	case nil:
		return "null"
	default:
		return "unknown"
	}
}

// TestOpenAPIResponseSchemaFidelity: SCHEMA-005. Beyond route presence, the
// actual handler response must match the documented response SCHEMA. This
// validates GET /v1/editions field-by-field against openapi.json: a documented
// field whose type was mutated in the spec (without touching the handler) — or a
// handler field whose type drifted from the spec — reddens this test. Dependency-
// free (no JSON-Schema library), so it adds no external dependency.
func TestOpenAPIResponseSchemaFidelity(t *testing.T) {
	want := docResponseProps(t, "/v1/editions")

	srv := testServer(fakePinger{})
	rec := do(srv, http.MethodGet, "/v1/editions")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/editions = %d", rec.Code)
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode editions response: %v", err)
	}

	checked := 0
	for field, docType := range want {
		v, present := got[field]
		// Optional fields (omitempty) may be absent on the community/unlicensed
		// truth; SCHEMA-005 asserts TYPE FIDELITY for the fields that ARE present.
		if !present || v == nil {
			continue
		}
		if rt := jsonType(v); rt != docType {
			// "number" and "integer" are both float64 at runtime; treat as compatible.
			if docType != "number" || rt != "integer" {
				t.Errorf("field %q: handler emits JSON %s, openapi.json documents %s (SCHEMA-005 schema drift)", field, rt, docType)
			}
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no editions fields were type-checked — the fidelity guard is vacuous")
	}
}

// Whoever writes a client has to know what a refusal looks like before the first one comes.
func TestEveryOperationDescribesItsRefusals(t *testing.T) {
	var spec struct {
		Security []any
		Paths    map[string]map[string]json.RawMessage
	}
	if err := json.Unmarshal(openapiJSON, &spec); err != nil {
		t.Fatal(err)
	}
	for path, methods := range spec.Paths {
		for method, raw := range methods {
			if method == "parameters" {
				continue
			}
			var op struct {
				Security   *[]any
				Permission string `json:"x-required-permission"`
				Body       any    `json:"requestBody"`
				Responses  map[string]any
			}
			if err := json.Unmarshal(raw, &op); err != nil {
				t.Fatalf("%s %s: %v", method, path, err)
			}
			want := []string{"default"}
			if op.Security == nil && len(spec.Security) > 0 || op.Security != nil && len(*op.Security) > 0 {
				want = append(want, "401")
			}
			if op.Permission != "" {
				want = append(want, "403")
			}
			if strings.Contains(path, "{") {
				want = append(want, "404")
			}
			if op.Body != nil {
				want = append(want, "400", "422")
			}
			for _, status := range want {
				if op.Responses[status] == nil {
					t.Errorf("%s %s does not say what %s looks like: add {\"$ref\": \"#/components/responses/ErrorResponse\"}", strings.ToUpper(method), path, status)
				}
			}
		}
	}
}

func TestAMalformedRequestSaysWhichPart(t *testing.T) {
	uuid := &pgconn.PgError{Code: "22P02", Message: `invalid input syntax for type uuid: "nonsense"`}
	for _, c := range []struct {
		pattern, path string
		err           *pgconn.PgError
		want          string
	}{
		{"GET /v1/tests/{id}", "/v1/tests/nonsense", uuid, "id in the address is malformed; an ID looks like 123e4567-e89b-42d3-a456-426614174000"},
		{"GET /v1/results", "/v1/results?test_id=nonsense", uuid, "the parameter test_id is malformed; an ID looks like 123e4567-e89b-42d3-a456-426614174000"},
		{"POST /v1/alerts", "/v1/alerts", uuid, "an ID in the request is malformed; an ID looks like 123e4567-e89b-42d3-a456-426614174000"},
		{"GET /v1/results", "/v1/results?from=yesterday", &pgconn.PgError{Code: "22P02", Message: `invalid input syntax for type bigint: "yesterday"`}, "the parameter from is malformed"},
		{"GET /v1/results", "/v1/results", &pgconn.PgError{Code: "22P02", Message: `invalid input syntax for type json, from another row`}, "malformed id or request parameter"},
	} {
		mux, rec := http.NewServeMux(), httptest.NewRecorder()
		mux.Handle(c.pattern, apiHandler(func(http.ResponseWriter, *http.Request) error { return c.err }))
		method, _, _ := strings.Cut(c.pattern, " ")
		mux.ServeHTTP(rec, httptest.NewRequest(method, c.path, nil))
		var got struct{ Error struct{ Message string } }
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusBadRequest || got.Error.Message != c.want {
			t.Errorf("%s = %d %q, want 400 %q", c.path, rec.Code, got.Error.Message, c.want)
		}
	}
}
