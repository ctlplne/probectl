// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// AlertDescriber may give an alert's incident signal a better title and
// summary than the rule name alone; "" keeps the default.
type AlertDescriber func(ctx context.Context, a alert.Alert) (title, summary string)

const maxErrorInTitle = 120

// ProbeAlertDescriber names a synthetic test alert after its test and the
// newest error that test's agent reported, so an incident reads "checkout
// failing: connection refused" instead of "Test failing firing 10.0.0.5".
// The test is read inside the alert's own tenant scope and the error comes
// from that tenant's partition of the result view.
func ProbeAlertDescriber(pool *pgxpool.Pool, latest *LatestResults) AlertDescriber {
	return func(ctx context.Context, a alert.Alert) (string, string) {
		testID := a.Labels["test_id"]
		if pool == nil || testID == "" || a.TenantID == "" || !strings.HasPrefix(a.Metric, "probectl_probe_") {
			return "", ""
		}
		var name string
		_ = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(a.TenantID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			t, err := (store.Tests{}).Get(ctx, sc, testID)
			if err == nil {
				name = t.Name
			}
			return nil
		})
		if name == "" {
			return "", ""
		}
		errText := latestProbeError(latest, a.TenantID, testID, a.Labels["agent_id"])
		return describeProbeAlert(a, name, errText)
	}
}

// latestProbeError is the newest failing result's error for the test (on the
// alert's agent when it has one) in the tenant's own result partition.
func latestProbeError(latest *LatestResults, tenant, testID, agentID string) string {
	if latest == nil {
		return ""
	}
	var best ResultView
	for _, rv := range latest.List(tenant) {
		if rv.Success || rv.Error == "" || rv.Attributes[otel.AttrTestID] != testID {
			continue
		}
		if agentID != "" && rv.AgentID != agentID {
			continue
		}
		if rv.ObservedAt.After(best.ObservedAt) {
			best = rv
		}
	}
	return best.Error
}

func describeProbeAlert(a alert.Alert, name, errText string) (string, string) {
	// Several rules can watch one test; a rule other than the default
	// "Test failing" stays named so each signal says which rule fired.
	rule := ""
	if a.RuleName != "" && a.RuleName != alert.TestFailingRuleName {
		rule = " (" + a.RuleName + ")"
	}
	if a.State == alert.StateResolved {
		return name + " recovered" + rule, a.Reason
	}
	title := name + ": " + a.RuleName
	if a.Metric == alert.ProbeSuccessMetric {
		title = name + " failing" + rule
	}
	summary := a.Reason
	if errText != "" {
		short := errText
		if len(short) > maxErrorInTitle {
			short = short[:maxErrorInTitle-1] + "…"
		}
		title += ": " + short
		summary = errText + " (" + a.Reason + ")"
	}
	return title, summary
}
