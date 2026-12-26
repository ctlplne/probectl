// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/endpoint"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/topology"
)

// AlertDescriber may give an alert's incident signal a better title and
// summary than the rule name alone; "" keeps the default.
type AlertDescriber func(ctx context.Context, a alert.Alert) (title, summary string)

const maxErrorInTitle = 120

// ProbeAlertDescriber names a synthetic test alert after its test and the
// newest error that test's agent reported, so an incident reads "checkout
// failing: nothing listens there" instead of "Test failing firing 10.0.0.5". An
// alert about a device carries the name that the device gave itself.
func ProbeAlertDescriber(pool *pgxpool.Pool, latest *LatestResults, topo topology.Store, laptops LaptopErrors) AlertDescriber {
	return func(ctx context.Context, a alert.Alert) (string, string) {
		about := aboutAlert(ctx, pool, latest, topo, laptops, a)
		if a.Labels["device"] != "" && about.Name != "" && a.Metric != alert.TrapMetric {
			a.About = about
			return alertSignalTitle(a, about.Name), alert.Sentence(a)
		}
		if !strings.HasPrefix(a.Metric, "probectl_probe_") {
			return "", ""
		}
		if a.Labels["test_id"] != "" {
			if about.Name == "" {
				return "", ""
			}
			return describeProbeAlert(a, about.Name, about.Detail)
		}
		if a.Metric != alert.ProbeSuccessMetric {
			return "", ""
		}
		return describeOwnCheck(a, about)
	}
}

// AlertAbout names what an alert is about for the people who are told of it, and the page that
// shows it.
func (s *Server) AlertAbout(ctx context.Context, a alert.Alert) alert.About {
	laptops, _ := s.endpointViews.(LaptopErrors)
	about := aboutAlert(ctx, s.pool, s.latestResults, s.topo, laptops, a)
	origin := s.consoleOrigin(ctx, a.TenantID)
	if origin == "" {
		return about
	}
	incidentID, isIncident := strings.CutPrefix(a.RuleID, "incident-")
	switch {
	case isIncident:
		about.Link = origin + "/ui/incidents?" + url.Values{"incident": {incidentID}}.Encode()
	case strings.HasPrefix(a.RuleID, "test"): // a trial message has no alert behind it
		about.Link = origin + "/ui/alerts"
	default:
		about.Link = origin + "/ui/alerts?" + url.Values{"alert": {a.Reference()}}.Encode()
	}
	return about
}

// consoleOrigin is the address at which people open this tenant's console: the tenant's own
// domain, or the one that sign-in comes back to. It is empty when the server was never told one.
func (s *Server) consoleOrigin(ctx context.Context, tenant string) string {
	if s.customerBranding != nil && tenant != "" {
		if host, err := s.customerBranding.HostForTenant(ctx, tenant); err == nil && host != "" {
			return "https://" + host
		}
	}
	if s.cfg == nil {
		return ""
	}
	if s.cfg.SAMLBaseURL != "" {
		return s.cfg.SAMLBaseURL
	}
	if back, err := url.Parse(s.cfg.OIDCRedirectURL); err == nil && back.Scheme == "https" && back.Host != "" {
		return "https://" + back.Host
	}
	return ""
}

// aboutAlert reads the names of an alert's test and agent inside the alert's own tenant, and the
// newest error from that tenant's part of the results.
func aboutAlert(ctx context.Context, pool *pgxpool.Pool, latest *LatestResults, topo topology.Store, laptops LaptopErrors, a alert.Alert) alert.About {
	var testName, target, agentName string
	testID, agentID := a.Labels["test_id"], a.Labels["agent_id"]
	if a.TenantID == "" {
		return alert.About{}
	}
	if pool != nil && (testID != "" || agentID != "") {
		_ = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(a.TenantID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			if testID != "" {
				if test, err := (store.Tests{}).Get(ctx, sc, testID); err == nil {
					testName, target = test.Name, test.Target
				}
			}
			if agentID != "" {
				if agent, err := (store.Agents{}).Get(ctx, sc, agentID); err == nil {
					agentName = agent.Name
				}
			}
			return nil
		})
	}
	out := namesOf(a.Metric, a.Labels, testName, agentName)
	out.Target = target
	if device := a.Labels["device"]; device != "" && out.Name == "" {
		out.Name = devicePort(cmp.Or(a.Labels["device_name"], deviceNames(topo, a.TenantID)[device]), a.Labels)
	}
	if testID != "" && a.State != alert.StateResolved {
		out.Detail = shortError(alert.PlainFailure(latestProbeError(latest.List(a.TenantID), testID, agentID)))
	}
	if a.State != alert.StateResolved && out.Detail == "" {
		out.Detail = laptopError(laptops, a.TenantID, a.Labels)
	}
	return out
}

// LaptopErrors knows why the newest check of a site from a laptop failed.
type LaptopErrors interface {
	SessionError(tenant, agent, target string) string
}

// laptopError is that reason in words for a laptop's own check, and "" for everything else.
func laptopError(laptops LaptopErrors, tenant string, labels map[string]string) string {
	if laptops == nil || labels["canary_type"] != endpoint.TypeSession {
		return ""
	}
	return shortError(alert.PlainFailure(laptops.SessionError(tenant, labels["agent_id"], labels["server_address"])))
}

// deviceNames are the names that the tenant's devices gave themselves, by address.
func deviceNames(topo topology.Store, tenant string) map[string]string {
	if topo == nil {
		return nil
	}
	graph, err := topo.ForTenant(tenant)
	if err != nil {
		return nil
	}
	names := map[string]string{}
	for _, device := range devicesFromSnapshot(graph.Latest()) {
		if device.Name != device.Address {
			names[device.Address] = device.Name
		}
	}
	return names
}

func devicePort(name string, labels map[string]string) string {
	if port := labels["if_name"]; name != "" && port != "" {
		return name + " " + port
	}
	return name
}

// namesOf says what an alert is about and who measured it, from the names of its test and agent.
func namesOf(metric string, labels map[string]string, testName, agentName string) alert.About {
	switch kind := labels["canary_type"]; {
	case metric == alert.AgentUpMetric:
		return alert.About{Name: firstNonEmptyString(agentName, labels["agent_name"])}
	case labels["test_id"] == "" && kind == "rum":
		return alert.About{Agent: "the browsers of visitors"}
	case labels["test_id"] == "" && strings.HasPrefix(kind, "endpoint."):
		return alert.About{Agent: firstNonEmptyString(agentName, "a laptop")}
	default:
		return alert.About{Name: testName, Agent: agentName}
	}
}

func shortError(text string) string {
	runes := []rune(text)
	if len(runes) <= maxErrorInTitle {
		return text
	}
	return string(runes[:maxErrorInTitle-1]) + "…"
}

// describeOwnCheck names what a laptop or a visitor's browser measured by itself.
// These checks share the metric of the tests, and "Test failing" would send
// people looking for a test that does not exist.
func describeOwnCheck(a alert.Alert, about alert.About) (string, string) {
	target, kind := a.Labels["server_address"], a.Labels["canary_type"]
	if target == "" || a.RuleName != alert.TestFailingRuleName {
		return "", ""
	}
	failing := a.State != alert.StateResolved
	switch {
	case strings.HasPrefix(kind, "endpoint.") && kind != endpoint.TypeSession: // somebody's own rule about Wi-Fi, the router or the provider
		if failing {
			return capitalized(about.Agent) + " has trouble with its own connection", "The laptop's verdict on its surroundings, not a test of " + target + "."
		}
		return capitalized(about.Agent) + " has no more trouble with its own connection", "The laptop's verdict on its surroundings, not a test of " + target + "."
	case kind == endpoint.TypeSession:
		who := capitalized(about.Agent)
		if failing && about.Detail != "" {
			return who + " cannot reach " + target + ": " + about.Detail, "Measured by the laptop itself, not by a test."
		}
		if failing {
			return who + " cannot reach " + target, "Measured by the laptop itself, not by a test."
		}
		return who + " reaches " + target + " again", "Measured by the laptop itself, not by a test."
	case kind == "rum":
		if failing {
			return "Visitors see errors on " + target, "Reported by the browsers of visitors, not by a test."
		}
		return "Visitors see no more errors on " + target, "Reported by the browsers of visitors, not by a test."
	}
	return "", ""
}

func capitalized(text string) string {
	first, size := utf8.DecodeRuneInString(text)
	if size == 0 {
		return text
	}
	return string(unicode.ToUpper(first)) + text[size:]
}

// latestProbeError is the newest failing result's error for the test (on the
// alert's agent when it has one) in the tenant's own result partition.
func latestProbeError(results []ResultView, testID, agentID string) string {
	var best ResultView
	for _, rv := range results {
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
	a.About.Name = name
	said := alert.Sentence(a)
	if a.State == alert.StateResolved {
		return name + " recovered" + rule, said
	}
	title := name + ": " + a.RuleName
	if a.Metric == alert.ProbeSuccessMetric {
		title = name + " failing" + rule
	}
	if errText == "" {
		return title, said
	}
	title += ": " + shortError(errText)
	if a.Metric == alert.ProbeSuccessMetric {
		return title, errText
	}
	return title, said + ". It answered: " + errText
}

// goneAfterSilence ends an alert whose series has sent nothing for so long that nobody can say
// any more whether it is well. It is as long as an incident waits for something new.
const goneAfterSilence = 24 * time.Hour

// inUseKept is how long the tests and agents of a tenant are known without looking again. It is shorter than the time
// between two looks at the rules.
const inUseKept = 10 * time.Second

// alertSubjectGone looks inside the tenant whether the test and the agent of a series still
// exist. A test that only runs seldom, or an agent that is offline, still does.
func alertSubjectGone(pool *pgxpool.Pool, tenant tenancy.ID, log *slog.Logger) alert.GoneCheck {
	var mu sync.Mutex
	var tests map[string]bool // whether each is switched on
	var agents map[string]string
	var read time.Time
	look := func(ctx context.Context) error {
		read = time.Now()
		return tenancy.InTenant(tenancy.WithTenant(ctx, tenant), pool, func(ctx context.Context, sc tenancy.Scope) (err error) {
			if tests, err = (store.Tests{}).Switches(ctx, sc); err == nil {
				agents, err = (store.Agents{}).AllNames(ctx, sc)
			}
			return err
		})
	}
	why := func(labels map[string]string) string {
		if id := labels["test_id"]; id != "" {
			if on, exists := tests[id]; !exists {
				return "is no longer measured: the test was deleted"
			} else if !on {
				return "is no longer measured: the test is switched off"
			}
		}
		if id := labels["agent_id"]; id != "" {
			if _, exists := agents[id]; !exists {
				return "is no longer measured: its agent was removed"
			}
		}
		return ""
	}
	return func(ctx context.Context, _ string, labels map[string]string, silent time.Duration) string {
		mu.Lock()
		defer mu.Unlock()
		known := why(labels)
		if age := time.Since(read); age > inUseKept || known != "" && age > time.Second { // it may have come since
			if err := look(ctx); err != nil {
				read = time.Time{}
				log.Warn("could not check whether the test of an alert still exists", "tenant_id", tenant.String(), "error", err)
				return ""
			}
			known = why(labels)
		}
		if known == "" && silent >= goneAfterSilence {
			return "is no longer measured: nothing came for a day"
		}
		return known
	}
}
