// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A stored series names its test and its agent by their ids, which stay the same when
// somebody renames them. Grafana shows labels to people, so an answer also says what the
// tenant calls them, and a query can ask by that name.

// seriesNamed is one kind of thing that a series belongs to.
type seriesNamed struct {
	label, idLabel, permission string
	some                       func(context.Context, tenancy.Scope, []string) (map[string]string, error)
	all                        func(context.Context, tenancy.Scope) (map[string]string, error)
}

var seriesNameKinds = []seriesNamed{
	{"test", "test_id", permTestRead, store.Tests{}.Names, store.Tests{}.AllNames},
	{"agent", "agent_id", permAgentRead, store.Agents{}.Names, store.Agents{}.AllNames},
}

// maxSeriesNameMatches is how many tests with one name a query can ask for at once.
const maxSeriesNameMatches = 6

// namesOf reads names by id, or every name when ids is nil. It has none for a reader who may not
// see the things themselves.
func (s *Server) namesOf(ctx context.Context, tenant string, kind seriesNamed, ids []string) map[string]string {
	if s.pool == nil || s.authorize(ctx, auth.PrincipalFrom(ctx), kind.permission, auth.RBACGlobal, map[string]string{auth.ResourceTenantKey: tenant}) != nil {
		return nil
	}
	var names map[string]string
	if err := s.inTenantID(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		if ids == nil {
			names, err = kind.all(ctx, sc)
		} else {
			names, err = kind.some(ctx, sc, ids)
		}
		return err
	}); err != nil {
		s.log.Warn("names for series could not be read", "tenant_id", tenant, "label", kind.label, "error", err)
	}
	return names
}

// nameSeries adds the name of the test and of the agent to each series that has one.
func (s *Server) nameSeries(ctx context.Context, tenant string, series []promapi.ResultSeries) []promapi.ResultSeries {
	for _, kind := range seriesNameKinds {
		ids := []string{}
		for _, one := range series {
			if id := one.Labels[kind.idLabel]; id != "" && reportRequirementUUID(id) {
				ids = append(ids, id)
			}
		}
		slices.Sort(ids)
		if ids = slices.Compact(ids); len(ids) == 0 {
			continue
		}
		names := s.namesOf(ctx, tenant, kind, ids)
		for i := range series {
			if name := names[series[i].Labels[kind.idLabel]]; name != "" {
				series[i].Labels = maps.Clone(series[i].Labels)
				series[i].Labels[kind.label] = name
			}
		}
	}
	return series
}

// selectByName turns test="Shop" and agent="hq" into the ids behind the names. A name that
// nothing has selects nothing.
func (s *Server) selectByName(ctx context.Context, tenant string, sel promapi.Selector) (promapi.Selector, error) {
	for _, kind := range seriesNameKinds {
		at := slices.IndexFunc(sel.Matchers, func(m promapi.Matcher) bool { return m.Name == kind.label })
		if at < 0 {
			continue
		}
		if sel.Matchers[at].Op != "=" {
			return sel, fmt.Errorf(`%s takes one name, as %s="name"`, kind.label, kind.label)
		}
		ids := []string{}
		for id, name := range s.namesOf(ctx, tenant, kind, nil) {
			if name == sel.Matchers[at].Value {
				ids = append(ids, id)
			}
		}
		if slices.Sort(ids); len(ids) > maxSeriesNameMatches {
			return sel, fmt.Errorf("more than %d have the name %q; use %s", maxSeriesNameMatches, sel.Matchers[at].Value, kind.idLabel)
		}
		if len(ids) == 0 {
			ids = []string{"none"}
		}
		byID, err := promapi.ParseSelector(`{` + kind.idLabel + `=~"` + strings.Join(ids, "|") + `"}`)
		if err != nil {
			return sel, err
		}
		sel.Matchers = slices.Concat(sel.Matchers[:at:at], byID.Matchers, sel.Matchers[at+1:])
	}
	return sel, nil
}

// seriesNameLabels are the labels that nameSeries adds to series with these labels.
func seriesNameLabels(labels []string) []string {
	out := []string{}
	for _, kind := range seriesNameKinds {
		if slices.Contains(labels, kind.idLabel) {
			out = append(out, kind.label)
		}
	}
	return out
}

// seriesNameValues are the names to choose from for a label that nameSeries adds. The
// second result is false for every other label.
func (s *Server) seriesNameValues(ctx context.Context, tenant, label string) ([]string, bool) {
	for _, kind := range seriesNameKinds {
		if kind.label == label {
			return withValues(nil, slices.Collect(maps.Values(s.namesOf(ctx, tenant, kind, nil)))), true
		}
	}
	return nil, false
}
