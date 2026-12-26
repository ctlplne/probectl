// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package terraformprovider implements the native Terraform provider for
// self-hosted probectl deployments.
package terraformprovider

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

	"github.com/ctlplne/probectl/internal/crypto"
)

// New returns the Terraform provider schema.
func New() *schema.Provider {
	p := &schema.Provider{
		Schema: map[string]*schema.Schema{
			"ca_file": {
				Type:        schema.TypeString,
				Optional:    true,
				DefaultFunc: schema.EnvDefaultFunc("PROBECTL_CA_FILE", ""),
				Description: "PEM CA bundle for verifying the API certificate. Empty uses system roots; an invalid bundle fails closed.",
			},
			"api_url": {
				Type:        schema.TypeString,
				Optional:    true,
				DefaultFunc: schema.EnvDefaultFunc("PROBECTL_API_URL", nil),
				Description: "Self-hosted probectl API base URL. Remote URLs must be https; http is accepted only for loopback test instances.",
			},
			"tenant": {
				Type:        schema.TypeString,
				Optional:    true,
				DefaultFunc: schema.EnvDefaultFunc("PROBECTL_TENANT", nil),
				Description: "Tenant header for tenant-scoped /v1 resources.",
			},
			"token": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				DefaultFunc: schema.EnvDefaultFunc("PROBECTL_API_TOKEN", nil),
				Description: "Bearer token for the self-hosted probectl API.",
			},
		},
		ResourcesMap: map[string]*schema.Resource{
			"probectl_test":                 resourceTest(),
			"probectl_alert_route":          resourceAlertRoute(),
			"probectl_notification_channel": resourceNotificationChannel(),
			"probectl_maintenance_window":   resourceMaintenanceWindow(),
			"probectl_provider_tenant":      resourceProviderTenant(),
			"probectl_api_resource":         resourceAPIResource(),
		},
		DataSourcesMap: map[string]*schema.Resource{
			"probectl_tenant":  dataSourceTenant(),
			"probectl_tenants": dataSourceTenants(),
			"probectl_test":    dataSourceTest(),
			"probectl_tests":   dataSourceTests(),
			"probectl_agent":   dataSourceAgent(),
			"probectl_agents":  dataSourceAgents(),
		},
	}
	p.ConfigureContextFunc = configure
	return p
}

type client struct {
	baseURL string
	tenant  string
	token   string
	hc      *http.Client
}

func configure(_ context.Context, d *schema.ResourceData) (interface{}, diag.Diagnostics) {
	baseURL := strings.TrimRight(d.Get("api_url").(string), "/")
	if err := validateAPIURL(baseURL); err != nil {
		return nil, diag.FromErr(err)
	}
	hc, err := crypto.HardenedHTTPClientWithCAFile(30*time.Second, d.Get("ca_file").(string))
	if err != nil {
		return nil, diag.FromErr(fmt.Errorf("configure API CA bundle: %w", err))
	}
	return &client{
		baseURL: baseURL,
		tenant:  strings.TrimSpace(d.Get("tenant").(string)),
		token:   d.Get("token").(string),
		hc:      hc,
	}, nil
}

func validateAPIURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("api_url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("parse api_url: %w", err)
	}
	switch {
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && isLoopbackHost(u.Hostname()):
		return nil
	default:
		return fmt.Errorf("api_url must be https; http is allowed only for loopback")
	}
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *client) do(ctx context.Context, method, path string, body any, out any) (int, error) {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	// The provider/management plane is a distinct privilege domain. Never
	// leak a tenant selector onto it, even when this provider instance also
	// has a tenant configured for /v1 reads.
	if c.tenant != "" && !strings.HasPrefix(path, "/provider/") {
		req.Header.Set("X-Probectl-Tenant", c.tenant)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, fmt.Errorf("%s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// byID takes over an object that exists already, such as one made in the console.
func byID() *schema.ResourceImporter {
	return &schema.ResourceImporter{StateContext: schema.ImportStatePassthroughContext}
}

func resourceTest() *schema.Resource {
	return &schema.Resource{
		CreateContext: createTest,
		ReadContext:   readTest,
		UpdateContext: updateTest,
		DeleteContext: deleteByPath("/v1/tests/{id}"),
		Importer:      byID(),
		Schema: map[string]*schema.Schema{
			"name":             {Type: schema.TypeString, Required: true},
			"type":             {Type: schema.TypeString, Required: true},
			"target":           {Type: schema.TypeString, Optional: true},
			"interval_seconds": {Type: schema.TypeInt, Optional: true, Default: 60},
			// Without one the server gives what fits the type: 10 seconds to a web page, 60 to one in a browser.
			"timeout_seconds": {Type: schema.TypeInt, Optional: true, Computed: true},
			"enabled":         {Type: schema.TypeBool, Optional: true, Default: true},
			"params":          {Type: schema.TypeMap, Optional: true, Elem: &schema.Schema{Type: schema.TypeString}},
			"tags": words("Tags such as region = \"north\", by which people, rules and scripts find the test.",
				&schema.Schema{Type: schema.TypeMap, Optional: true, Elem: &schema.Schema{Type: schema.TypeString}}),
		},
	}
}

func testBody(d *schema.ResourceData) map[string]any {
	return map[string]any{
		"name":             d.Get("name").(string),
		"type":             d.Get("type").(string),
		"target":           d.Get("target").(string),
		"interval_seconds": d.Get("interval_seconds").(int),
		"timeout_seconds":  d.Get("timeout_seconds").(int),
		"enabled":          d.Get("enabled").(bool),
		"params":           stringMap(d.Get("params").(map[string]any)),
	}
}

func createTest(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var out map[string]any
	if _, err := meta.(*client).do(ctx, http.MethodPost, "/v1/tests", testBody(d), &out); err != nil {
		return diag.FromErr(err)
	}
	if said := setIDFromResponse(d, out); said.HasError() {
		return said
	}
	if said := setTestTags(ctx, d, meta); said.HasError() {
		return said
	}
	return readTest(ctx, d, meta)
}

func readTest(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var out map[string]any
	status, err := meta.(*client).do(ctx, http.MethodGet, "/v1/tests/"+url.PathEscape(d.Id()), nil, &out)
	if status == http.StatusNotFound {
		d.SetId("")
		return nil
	}
	if err != nil {
		return diag.FromErr(err)
	}
	setString(d, "name", out["name"])
	setString(d, "type", out["type"])
	setString(d, "target", out["target"])
	setInt(d, "interval_seconds", out["interval_seconds"])
	setInt(d, "timeout_seconds", out["timeout_seconds"])
	setBool(d, "enabled", out["enabled"])
	if err := d.Set("params", out["params"]); err != nil {
		return diag.FromErr(err)
	}
	return readTestTags(ctx, d, meta)
}

func updateTest(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var out map[string]any
	if _, err := meta.(*client).do(ctx, http.MethodPut, "/v1/tests/"+url.PathEscape(d.Id()), testBody(d), &out); err != nil {
		return diag.FromErr(err)
	}
	if said := setTestTags(ctx, d, meta); said.HasError() {
		return said
	}
	return setIDFromResponse(d, out)
}

func resourceAlertRoute() *schema.Resource {
	return &schema.Resource{
		CreateContext: createAlertRoute,
		ReadContext:   readAlertRoute,
		UpdateContext: updateAlertRoute,
		DeleteContext: deleteByPath("/v1/alerts/{id}"),
		Importer:      byID(),
		Schema: map[string]*schema.Schema{
			"name": {Type: schema.TypeString, Required: true},
			// metric is required for threshold and baseline rules (the server
			// says so); a trap rule's metric is fixed server-side.
			"metric":           {Type: schema.TypeString, Optional: true},
			"type":             {Type: schema.TypeString, Optional: true, Default: "threshold"},
			"comparison":       {Type: schema.TypeString, Optional: true, Default: "gt"},
			"threshold":        {Type: schema.TypeFloat, Optional: true},
			"window":           {Type: schema.TypeInt, Optional: true},
			"sensitivity":      {Type: schema.TypeFloat, Optional: true},
			"for_n":            {Type: schema.TypeInt, Optional: true},
			"renotify_seconds": {Type: schema.TypeInt, Optional: true},
			"severity":         {Type: schema.TypeString, Optional: true, Default: "warning"},
			"enabled":          {Type: schema.TypeBool, Optional: true, Default: true},
			"match":            {Type: schema.TypeMap, Optional: true, Elem: &schema.Schema{Type: schema.TypeString}},
			"channel":          {Type: schema.TypeList, Optional: true, Elem: channelSchema()},
			// D-61: what a type = "trap" rule matches in the tenant's stored SNMP traps.
			"trap":             {Type: schema.TypeList, Optional: true, MaxItems: 1, Elem: trapMatchSchema()},
			"alerting_active":  {Type: schema.TypeBool, Computed: true},
			"inactive_warning": {Type: schema.TypeString, Computed: true},
		},
	}
}

func channelSchema() *schema.Resource {
	return &schema.Resource{Schema: map[string]*schema.Schema{
		"type":       {Type: schema.TypeString, Required: true},
		"channel_id": {Type: schema.TypeString, Optional: true, Description: "a saved notification channel, with type \"saved\""},
		"url":        {Type: schema.TypeString, Optional: true},
		"recipients": {Type: schema.TypeList, Optional: true, Elem: &schema.Schema{Type: schema.TypeString}},
		"secret":     {Type: schema.TypeString, Optional: true, Sensitive: true},
	}}
}

// trapMatchSchema is the alert rule's trap block (D-61). OIDs compare with
// and without their leading dot, so "1.3.6.1.6.3.1.1.5.3" in configuration
// matches the ".1.3.6.1.6.3.1.1.5.3" the server stores without a diff.
func trapMatchSchema() *schema.Resource {
	oid := func(required bool) *schema.Schema {
		return &schema.Schema{Type: schema.TypeString, Required: required, Optional: !required, DiffSuppressFunc: sameOID}
	}
	return &schema.Resource{Schema: map[string]*schema.Schema{
		"trap_oid":       oid(true),
		"clear_trap_oid": oid(false),
		"device":         {Type: schema.TypeString, Optional: true},
		"varbind_oid":    oid(false),
		"varbind_value":  {Type: schema.TypeString, Optional: true},
		"hold_seconds":   {Type: schema.TypeInt, Optional: true, Default: 900},
	}}
}

func sameOID(_, stored, configured string, _ *schema.ResourceData) bool {
	return strings.TrimPrefix(strings.TrimSpace(stored), ".") == strings.TrimPrefix(strings.TrimSpace(configured), ".")
}

func alertBody(d *schema.ResourceData) map[string]any {
	if d.Get("type").(string) == "trap" {
		return trapAlertBody(d)
	}
	return map[string]any{
		"name":             d.Get("name").(string),
		"metric":           d.Get("metric").(string),
		"type":             d.Get("type").(string),
		"comparison":       d.Get("comparison").(string),
		"threshold":        d.Get("threshold").(float64),
		"window":           d.Get("window").(int),
		"sensitivity":      d.Get("sensitivity").(float64),
		"for_n":            d.Get("for_n").(int),
		"renotify_seconds": d.Get("renotify_seconds").(int),
		"severity":         d.Get("severity").(string),
		"enabled":          d.Get("enabled").(bool),
		"match":            stringMap(d.Get("match").(map[string]any)),
		"channels":         channels(d.Get("channel").([]any)),
	}
}

// trapAlertBody is a trap rule's request: the trap match plus the delivery
// fields every rule shares; the metric-rule fields do not apply and are not sent.
func trapAlertBody(d *schema.ResourceData) map[string]any {
	body := map[string]any{
		"name":             d.Get("name").(string),
		"type":             "trap",
		"for_n":            d.Get("for_n").(int),
		"renotify_seconds": d.Get("renotify_seconds").(int),
		"severity":         d.Get("severity").(string),
		"enabled":          d.Get("enabled").(bool),
		"channels":         channels(d.Get("channel").([]any)),
	}
	if list, ok := d.Get("trap").([]any); ok && len(list) == 1 {
		if m, ok := list[0].(map[string]any); ok {
			trap := map[string]any{"trap_oid": m["trap_oid"], "hold_seconds": m["hold_seconds"]}
			for _, k := range []string{"clear_trap_oid", "device", "varbind_oid", "varbind_value"} {
				if v, ok := m[k].(string); ok && v != "" {
					trap[k] = v
				}
			}
			body["trap"] = trap
		}
	}
	return body
}

// setTrap copies the server's trap match into state (absent for other types).
func setTrap(d *schema.ResourceData, value any) {
	m, ok := value.(map[string]any)
	if !ok {
		_ = d.Set("trap", nil)
		return
	}
	block := map[string]any{}
	for _, k := range []string{"trap_oid", "clear_trap_oid", "device", "varbind_oid", "varbind_value"} {
		if v, ok := m[k].(string); ok {
			block[k] = v
		}
	}
	switch v := m["hold_seconds"].(type) {
	case float64:
		block["hold_seconds"] = int(v)
	case json.Number:
		if n, err := strconv.Atoi(v.String()); err == nil {
			block["hold_seconds"] = n
		}
	}
	_ = d.Set("trap", []any{block})
}

func channels(raw []any) []map[string]any {
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		m, _ := item.(map[string]any)
		ch := map[string]any{
			"type": m["type"],
			"url":  m["url"],
		}
		for _, k := range []string{"secret", "channel_id"} {
			if v, ok := m[k].(string); ok && v != "" {
				ch[k] = v
			}
		}
		if rec, ok := m["recipients"].([]any); ok {
			vals := make([]string, 0, len(rec))
			for _, r := range rec {
				vals = append(vals, fmt.Sprint(r))
			}
			ch["recipients"] = vals
		}
		out = append(out, ch)
	}
	return out
}

func createAlertRoute(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var out map[string]any
	if _, err := meta.(*client).do(ctx, http.MethodPost, "/v1/alerts", alertBody(d), &out); err != nil {
		return diag.FromErr(err)
	}
	if w, ok := out["warning"]; ok {
		_ = d.Set("inactive_warning", fmt.Sprint(w))
	}
	return setIDFromResponse(d, out)
}

func readAlertRoute(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var out map[string]any
	status, err := meta.(*client).do(ctx, http.MethodGet, "/v1/alerts/"+url.PathEscape(d.Id()), nil, &out)
	if status == http.StatusNotFound {
		d.SetId("")
		return nil
	}
	if err != nil {
		return diag.FromErr(err)
	}
	setString(d, "name", out["name"])
	setString(d, "type", out["type"])
	setString(d, "severity", out["severity"])
	setBool(d, "enabled", out["enabled"])
	if out["type"] == "trap" {
		// The server fixes a trap rule's metric and gte-1 condition; reading
		// them back would fight the configuration on every plan.
		setTrap(d, out["trap"])
		return nil
	}
	setString(d, "metric", out["metric"])
	setString(d, "comparison", out["comparison"])
	setFloat(d, "threshold", out["threshold"])
	setInt(d, "window", out["window"])
	return nil
}

func updateAlertRoute(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var out map[string]any
	if _, err := meta.(*client).do(ctx, http.MethodPut, "/v1/alerts/"+url.PathEscape(d.Id()), alertBody(d), &out); err != nil {
		return diag.FromErr(err)
	}
	return setIDFromResponse(d, out)
}

func resourceProviderTenant() *schema.Resource {
	return &schema.Resource{
		CreateContext: createProviderTenant,
		ReadContext:   readProviderTenant,
		UpdateContext: updateProviderTenant,
		DeleteContext: providerTenantAction("offboard"),
		Schema: map[string]*schema.Schema{
			"slug":            {Type: schema.TypeString, Required: true, ForceNew: true},
			"name":            {Type: schema.TypeString, Required: true},
			"isolation_model": {Type: schema.TypeString, Optional: true},
			"residency":       {Type: schema.TypeString, Optional: true},
			"status":          {Type: schema.TypeString, Computed: true},
		},
	}
}

func providerTenantBody(d *schema.ResourceData) map[string]any {
	body := map[string]any{"slug": d.Get("slug").(string), "name": d.Get("name").(string)}
	if v := d.Get("isolation_model").(string); v != "" {
		body["isolation_model"] = v
	}
	if v := d.Get("residency").(string); v != "" {
		body["residency"] = v
	}
	return body
}

func createProviderTenant(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var out map[string]any
	if _, err := meta.(*client).do(ctx, http.MethodPost, "/provider/v1/tenants", providerTenantBody(d), &out); err != nil {
		return diag.FromErr(err)
	}
	if diags := setIDFromResponse(d, out); diags.HasError() {
		return diags
	}
	setString(d, "status", out["status"])
	return nil
}

func readProviderTenant(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var out struct {
		Items []map[string]any `json:"items"`
	}
	status, err := meta.(*client).do(ctx, http.MethodGet, "/provider/v1/tenants", nil, &out)
	if status == http.StatusNotFound {
		d.SetId("")
		return nil
	}
	if err != nil {
		return diag.FromErr(err)
	}
	for _, item := range out.Items {
		if fmt.Sprint(item["id"]) == d.Id() {
			setString(d, "slug", item["slug"])
			setString(d, "name", item["name"])
			setString(d, "status", item["status"])
			setString(d, "isolation_model", item["isolation_model"])
			setString(d, "residency", item["residency"])
			return nil
		}
	}
	d.SetId("")
	return nil
}

func updateProviderTenant(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	body := map[string]any{"name": d.Get("name").(string)}
	var out map[string]any
	if _, err := meta.(*client).do(ctx, http.MethodPatch, "/provider/v1/tenants/"+url.PathEscape(d.Id()), body, &out); err != nil {
		return diag.FromErr(err)
	}
	setString(d, "status", out["status"])
	return nil
}

func providerTenantAction(action string) schema.DeleteContextFunc {
	return func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		if _, err := meta.(*client).do(ctx, http.MethodPost, "/provider/v1/tenants/"+url.PathEscape(d.Id())+"/"+action, nil, nil); err != nil {
			return diag.FromErr(err)
		}
		d.SetId("")
		return nil
	}
}

func resourceAPIResource() *schema.Resource {
	return &schema.Resource{
		Description:   "Anything that the API can do and no other resource here covers. It cannot see what somebody changes elsewhere.",
		CreateContext: createAPIResource,
		ReadContext:   readAPIResource,
		UpdateContext: updateAPIResource,
		DeleteContext: deleteAPIResource,
		Schema: map[string]*schema.Schema{
			"method":        words("How it is made: POST, or PUT for something whose address is known.", &schema.Schema{Type: schema.TypeString, Required: true}),
			"path":          words("The address under the server's own, such as /v1/slos/definitions.", &schema.Schema{Type: schema.TypeString, Required: true}),
			"body":          words("The request as JSON.", &schema.Schema{Type: schema.TypeString, Optional: true, Sensitive: true}),
			"id_attribute":  words("The field of the answer that holds the id.", &schema.Schema{Type: schema.TypeString, Optional: true, Default: "id"}),
			"read_method":   {Type: schema.TypeString, Optional: true, Default: "GET"},
			"read_path":     words("Where it can be read, with {id}. Without it nobody looks whether it still exists.", &schema.Schema{Type: schema.TypeString, Optional: true}),
			"update_method": words("How a changed body is sent. PUT for something that a POST made.", &schema.Schema{Type: schema.TypeString, Optional: true}),
			"update_path":   words("Where to, with {id}. For something that a POST made it is the path with /{id}.", &schema.Schema{Type: schema.TypeString, Optional: true}),
			"delete_method": {Type: schema.TypeString, Optional: true, Default: "DELETE"},
			"delete_path":   words("What destroy calls, with {id}. For something that a POST made it is the path with /{id}. For anything else destroy deletes nothing on the server without it, and says so.", &schema.Schema{Type: schema.TypeString, Optional: true}),
			"response_json": {Type: schema.TypeString, Computed: true, Sensitive: true},
		},
	}
}

// its is the address of the object that a POST made, or "" for anything else.
func its(d *schema.ResourceData) string {
	if !strings.EqualFold(d.Get("method").(string), http.MethodPost) || d.Get("id_attribute").(string) == "" {
		return ""
	}
	path, _, _ := strings.Cut(d.Get("path").(string), "?")
	return strings.TrimRight(path, "/") + "/{id}"
}

// updateAPIResource changes the object. A changed body used to be sent as a second POST, which made a second one.
func updateAPIResource(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	method, path := cmp.Or(d.Get("update_method").(string), http.MethodPut), cmp.Or(d.Get("update_path").(string), its(d))
	if path == "" {
		return createAPIResource(ctx, d, meta) // a PUT that made it changes it too
	}
	body, err := parseOptionalJSON(d.Get("body").(string))
	if err != nil {
		return diag.FromErr(err)
	}
	var out map[string]any
	if _, err := meta.(*client).do(ctx, strings.ToUpper(method), strings.ReplaceAll(path, "{id}", url.PathEscape(d.Id())), body, &out); err != nil {
		return diag.FromErr(err)
	}
	raw, _ := json.Marshal(out)
	return diag.FromErr(d.Set("response_json", string(raw)))
}

func createAPIResource(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	body, err := parseOptionalJSON(d.Get("body").(string))
	if err != nil {
		return diag.FromErr(err)
	}
	var out map[string]any
	if _, err := meta.(*client).do(ctx, strings.ToUpper(d.Get("method").(string)), d.Get("path").(string), body, &out); err != nil {
		return diag.FromErr(err)
	}
	raw, _ := json.Marshal(out)
	_ = d.Set("response_json", string(raw))
	idAttr := d.Get("id_attribute").(string)
	if idAttr != "" {
		if id := fmt.Sprint(out[idAttr]); id != "" && id != "<nil>" {
			d.SetId(id)
			return nil
		}
	}
	d.SetId(stableID(d.Get("method").(string), d.Get("path").(string), d.Get("body").(string)))
	return nil
}

func readAPIResource(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	readPath := d.Get("read_path").(string)
	if readPath == "" {
		return nil
	}
	var out map[string]any
	status, err := meta.(*client).do(ctx, strings.ToUpper(d.Get("read_method").(string)), strings.ReplaceAll(readPath, "{id}", url.PathEscape(d.Id())), nil, &out)
	if status == http.StatusNotFound {
		d.SetId("")
		return nil
	}
	if err != nil {
		return diag.FromErr(err)
	}
	raw, _ := json.Marshal(out)
	_ = d.Set("response_json", string(raw))
	return nil
}

func deleteAPIResource(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	deletePath := cmp.Or(d.Get("delete_path").(string), its(d))
	if deletePath == "" {
		d.SetId("")
		return diag.Diagnostics{{Severity: diag.Warning, Summary: "Nothing was deleted on the server",
			Detail: "What " + d.Get("method").(string) + " " + d.Get("path").(string) + " made is still there. Set delete_path if destroy should take it away."}}
	}
	status, err := meta.(*client).do(ctx, strings.ToUpper(d.Get("delete_method").(string)), strings.ReplaceAll(deletePath, "{id}", url.PathEscape(d.Id())), nil, nil)
	if err != nil && status != http.StatusNotFound {
		return diag.FromErr(err)
	}
	d.SetId("")
	return nil
}

func parseOptionalJSON(raw string) (any, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func deleteByPath(pattern string) schema.DeleteContextFunc {
	return func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		path := strings.ReplaceAll(pattern, "{id}", url.PathEscape(d.Id()))
		if _, err := meta.(*client).do(ctx, http.MethodDelete, path, nil, nil); err != nil {
			return diag.FromErr(err)
		}
		d.SetId("")
		return nil
	}
}

func setIDFromResponse(d *schema.ResourceData, out map[string]any) diag.Diagnostics {
	id := strings.TrimSpace(fmt.Sprint(out["id"]))
	if id == "" || id == "<nil>" {
		return diag.FromErr(fmt.Errorf("probectl response did not include id"))
	}
	d.SetId(id)
	return nil
}

func stringMap(raw map[string]any) map[string]string {
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		out[k] = fmt.Sprint(v)
	}
	return out
}

func setString(d *schema.ResourceData, key string, value any) {
	if value == nil {
		return
	}
	_ = d.Set(key, fmt.Sprint(value))
}

func setBool(d *schema.ResourceData, key string, value any) {
	if v, ok := value.(bool); ok {
		_ = d.Set(key, v)
	}
}

func setInt(d *schema.ResourceData, key string, value any) {
	switch v := value.(type) {
	case int:
		_ = d.Set(key, v)
	case float64:
		_ = d.Set(key, int(v))
	case json.Number:
		if n, err := strconv.Atoi(v.String()); err == nil {
			_ = d.Set(key, n)
		}
	}
}

func setFloat(d *schema.ResourceData, key string, value any) {
	if v, ok := value.(float64); ok {
		_ = d.Set(key, v)
	}
}

func stableID(parts ...string) string {
	h := fnv.New128a()
	_, _ = h.Write([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h.Sum(nil))
}
