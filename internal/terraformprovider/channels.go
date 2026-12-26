// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package terraformprovider

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

const (
	channelsPath     = "/v1/notification-channels"
	maintenancePath  = "/v1/alerts/maintenance"
	testTagsReadPath = "/v1/tags/tests/resolve"
)

func words(description string, of *schema.Schema) *schema.Schema {
	of.Description = description
	return of
}

func listOfStrings() *schema.Schema {
	return &schema.Schema{Type: schema.TypeList, Optional: true, Elem: &schema.Schema{Type: schema.TypeString}}
}

// find reads the object with an id from a list that has no address for a single one.
func (c *client) find(ctx context.Context, path, id string) (map[string]any, error) {
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if _, err := c.do(ctx, http.MethodGet, path, nil, &list); err != nil {
		return nil, err
	}
	for _, item := range list.Items {
		if item["id"] == id {
			return item, nil
		}
	}
	return nil, nil
}

func resourceNotificationChannel() *schema.Resource {
	return &schema.Resource{
		Description:   "A place where people read messages: chat, a pager, mail or a webhook. Rules name it by its id.",
		CreateContext: createChannel,
		ReadContext:   readChannel,
		UpdateContext: updateChannel,
		DeleteContext: deleteByPath(channelsPath + "/{id}"),
		Importer:      byID(),
		Schema: map[string]*schema.Schema{
			"name":       words("What people call it.", &schema.Schema{Type: schema.TypeString, Required: true}),
			"type":       words("email, slack, teams, pagerduty, opsgenie or webhook.", &schema.Schema{Type: schema.TypeString, Required: true, ForceNew: true}),
			"url":        words("The address of a chat, a pager or a webhook. The server never gives it back, so a change that somebody makes elsewhere does not show.", &schema.Schema{Type: schema.TypeString, Optional: true, Sensitive: true}),
			"secret":     words("The key that signs a webhook, or that a pager asks for. The server never gives it back.", &schema.Schema{Type: schema.TypeString, Optional: true, Sensitive: true}),
			"recipients": words("The addresses of an email channel.", listOfStrings()),
			"incidents":  words("Which incidents it hears about by itself: none, warning (and critical) or critical.", &schema.Schema{Type: schema.TypeString, Optional: true, Default: "none"}),
			"summary":    words("How often it gets a summary of the network: none, daily, weekly or monthly.", &schema.Schema{Type: schema.TypeString, Optional: true, Default: "none"}),
			"summary_hour": words("The hour at which the summary goes out, from 0 to 23.",
				&schema.Schema{Type: schema.TypeInt, Optional: true, Default: 8, ValidateFunc: validation.IntBetween(0, 23)}),
			"summary_time_zone": words("The time zone of that hour, such as Europe/Berlin.",
				&schema.Schema{Type: schema.TypeString, Optional: true, Computed: true}),
		},
	}
}

func channelBody(d *schema.ResourceData) map[string]any {
	body := map[string]any{"name": d.Get("name"), "type": d.Get("type"), "incidents": d.Get("incidents"),
		"summary": d.Get("summary"), "summary_hour": d.Get("summary_hour")}
	for _, field := range []string{"url", "secret", "summary_time_zone"} {
		if value := d.Get(field).(string); value != "" {
			body[field] = value
		}
	}
	if recipients := d.Get("recipients").([]any); len(recipients) > 0 {
		body["recipients"] = recipients
	}
	return body
}

func createChannel(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var out map[string]any
	if _, err := meta.(*client).do(ctx, http.MethodPost, channelsPath, channelBody(d), &out); err != nil {
		return diag.FromErr(err)
	}
	if said := setIDFromResponse(d, out); said.HasError() {
		return said
	}
	return readChannel(ctx, d, meta)
}

func updateChannel(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	if _, err := meta.(*client).do(ctx, http.MethodPut, channelsPath+"/"+url.PathEscape(d.Id()), channelBody(d), nil); err != nil {
		return diag.FromErr(err)
	}
	return readChannel(ctx, d, meta)
}

func readChannel(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	channel, err := meta.(*client).find(ctx, channelsPath, d.Id())
	if err != nil {
		return diag.FromErr(err)
	}
	if channel == nil {
		d.SetId("")
		return nil
	}
	for _, field := range []string{"name", "type", "incidents", "summary", "summary_time_zone"} {
		setString(d, field, channel[field])
	}
	setInt(d, "summary_hour", channel["summary_hour"])
	return diag.FromErr(d.Set("recipients", channel["recipients"]))
}

func resourceMaintenanceWindow() *schema.Resource {
	return &schema.Resource{
		Description:   "A time in which alerts are kept quiet: they still show, and nobody is told.",
		CreateContext: putMaintenanceWindow,
		ReadContext:   readMaintenanceWindow,
		UpdateContext: putMaintenanceWindow,
		DeleteContext: deleteByPath(maintenancePath + "/{id}"),
		Importer:      byID(),
		Schema: map[string]*schema.Schema{
			"name":       words("What it is called on the page of the alerts.", &schema.Schema{Type: schema.TypeString, Required: true}),
			"reason":     words("Why it is there.", &schema.Schema{Type: schema.TypeString, Optional: true}),
			"starts_at":  words("When it begins, such as 2027-01-10T22:00:00Z.", timestamp()),
			"ends_at":    words("When it ends.", timestamp()),
			"recurrence": words("daily or weekly; without it, once.", &schema.Schema{Type: schema.TypeString, Optional: true}),
			"rule_ids":   words("The rules that it silences. Without this and without match it silences all of them.", listOfStrings()),
			"match":      words("Labels that an alert must have to be silenced, such as test_id.", &schema.Schema{Type: schema.TypeMap, Optional: true, Elem: &schema.Schema{Type: schema.TypeString}}),
		},
	}
}

// timestamp is a time that is the same however it is written.
func timestamp() *schema.Schema {
	return &schema.Schema{Type: schema.TypeString, Required: true, DiffSuppressFunc: func(_, stored, configured string, _ *schema.ResourceData) bool {
		a, errA := time.Parse(time.RFC3339, stored)
		b, errB := time.Parse(time.RFC3339, configured)
		return errA == nil && errB == nil && a.Equal(b)
	}}
}

func putMaintenanceWindow(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	body := map[string]any{"name": d.Get("name"), "reason": d.Get("reason"), "starts_at": d.Get("starts_at"), "ends_at": d.Get("ends_at"),
		"match": stringMap(d.Get("match").(map[string]any)), "rule_ids": d.Get("rule_ids")}
	if recurrence := d.Get("recurrence").(string); recurrence != "" {
		body["recurrence"] = recurrence
	}
	if d.Id() != "" {
		body["id"] = d.Id()
	}
	var out map[string]any
	if _, err := meta.(*client).do(ctx, http.MethodPost, maintenancePath, body, &out); err != nil {
		return diag.FromErr(err)
	}
	if said := setIDFromResponse(d, out); said.HasError() {
		return said
	}
	return readMaintenanceWindow(ctx, d, meta)
}

func readMaintenanceWindow(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	window, err := meta.(*client).find(ctx, maintenancePath, d.Id())
	if err != nil {
		return diag.FromErr(err)
	}
	if window == nil {
		d.SetId("")
		return nil
	}
	for _, field := range []string{"name", "reason", "starts_at", "ends_at", "recurrence"} {
		value, _ := window[field].(string)
		if err := d.Set(field, value); err != nil {
			return diag.FromErr(err)
		}
	}
	if err := d.Set("rule_ids", window["rule_ids"]); err != nil {
		return diag.FromErr(err)
	}
	return diag.FromErr(d.Set("match", window["match"]))
}

// setTestTags makes the tags that people gave a test those of the configuration.
func setTestTags(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	if !d.HasChange("tags") {
		return nil
	}
	_, err := meta.(*client).do(ctx, http.MethodPut, "/v1/tests/"+url.PathEscape(d.Id())+"/tags", map[string]any{"tags": stringMap(d.Get("tags").(map[string]any))}, nil)
	return diag.FromErr(err)
}

// readTestTags reads them back. Those of a rule or an import are not the configuration's business.
func readTestTags(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	if _, configured := d.GetOk("tags"); !configured {
		return nil // a token without the right to read tags is enough for a test without tags
	}
	var resolved struct {
		Items []struct {
			Items []struct{ Key, Value, Source string } `json:"items"`
		} `json:"items"`
	}
	if _, err := meta.(*client).do(ctx, http.MethodPost, testTagsReadPath, map[string]any{"test_ids": []string{d.Id()}}, &resolved); err != nil {
		return diag.FromErr(err)
	}
	given := map[string]string{}
	for _, test := range resolved.Items {
		for _, tag := range test.Items {
			if tag.Source == "manual" {
				given[tag.Key] = tag.Value
			}
		}
	}
	return diag.FromErr(d.Set("tags", given))
}
