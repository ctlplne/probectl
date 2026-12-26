// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tags"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// maxTagScan is how many pages of tests one request looks through for those that have a tag.
const maxTagScan = 20

// testPage is one page of a tenant's tests.
type testPage struct {
	after    string // the test before the first one, and then the last one that was looked at
	limit    int
	tenant   string
	tests    []store.Test
	refusals []store.AgentTestRefusal
	tags     map[string]map[string]string // by test and key, for somebody who may read them
	more     bool
}

// tagsWanted reads ?tag=key:value. Several have to hold together.
func tagsWanted(asked []string) (map[string]string, error) {
	wanted := map[string]string{}
	for _, one := range asked {
		key, value, ok := strings.Cut(one, ":")
		if key = strings.TrimSpace(key); !ok || key == "" {
			return nil, apierror.Validation("tag must be key:value, such as region:north")
		}
		wanted[key] = strings.TrimSpace(value)
	}
	return wanted, nil
}

// readTestPage fills the page with the next tests that have all wanted tags. A script had to ask for the tags of every
// test by itself to find those of a region.
func (s *Server) readTestPage(r *http.Request, page *testPage, wanted map[string]string) error {
	principal := auth.PrincipalFrom(r.Context())
	mayTags := principal != nil && s.pool != nil && s.permitted(r.Context(), principal, permTagsRead)
	if len(wanted) > 0 && !mayTags {
		return apierror.Forbidden("missing permission: " + permTagsRead)
	}
	page.tags = map[string]map[string]string{}
	if screen := screenOf(r); screen != nil && !screen.allTests {
		return s.readScreenTests(r, page, screen.tests)
	}
	step := page.limit
	if len(wanted) > 0 {
		step = store.MaxTestPageSize
	}
	for range maxTagScan {
		var found []store.Test
		if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) (err error) {
			if found, err = (store.Tests{}).ListPage(ctx, sc, page.after, step); err != nil {
				return err
			}
			if page.tenant == "" {
				page.tenant = sc.Tenant.String()
				page.refusals, err = (store.Agents{}).TestRefusals(ctx, sc)
			}
			return err
		}); err != nil {
			return err
		}
		if mayTags && len(found) > 0 {
			given, err := s.tagsOfTests(r.Context(), principal, found)
			if err != nil {
				if len(wanted) > 0 {
					return tagSubjectAPIError(err)
				}
				s.log.Warn("the tags of the tests could not be read; the list leaves them out", "tenant_id", page.tenant, "error", err)
			}
			for id, its := range given {
				page.tags[id] = its
			}
		}
		page.more = len(found) == step
		for _, t := range found {
			page.after = t.ID
			if !hasTags(page.tags[t.ID], wanted) {
				continue
			}
			if page.tests = append(page.tests, t); len(page.tests) == page.limit {
				page.more = page.more || t.ID != found[len(found)-1].ID
				return nil
			}
		}
		if !page.more || len(wanted) == 0 {
			return nil
		}
	}
	return nil
}

// readScreenTests fills the page with the tests that the board of a screen names, and nothing about them that it does
// not show.
func (s *Server) readScreenTests(r *http.Request, page *testPage, ids []string) error {
	return s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		page.tenant = sc.Tenant.String()
		for _, id := range slices.Compact(slices.Sorted(slices.Values(ids))) {
			t, err := (store.Tests{}).Get(ctx, sc, id)
			if refusal := (*apierror.Error)(nil); errors.As(err, &refusal) && refusal.Kind == apierror.KindNotFound {
				continue // it was deleted, and the board still names it
			}
			if err != nil {
				return err
			}
			page.tests = append(page.tests, *t)
		}
		return nil
	})
}

func hasTags(given, wanted map[string]string) bool {
	for key, value := range wanted {
		if its, has := given[key]; !has || its != value {
			return false
		}
	}
	return true
}

// tagsOfTests are the tags that hold for each test, from people, rules and imports, by its id and their key.
func (s *Server) tagsOfTests(ctx context.Context, principal *auth.Principal, tests []store.Test) (map[string]map[string]string, error) {
	input := tags.TestContextInput{TestIDs: make([]string, len(tests))}
	for i, t := range tests {
		input.TestIDs[i] = t.ID
	}
	resolved, err := resolveTestTagContext(ctx, principal, s.pool, s.flowStore, input, s.authorizeTestTagResource)
	if err != nil {
		return nil, err
	}
	out := make(map[string]map[string]string, len(resolved.Items))
	for _, t := range tests { // {} says that it has none, and no field that the reader may not see them
		out[t.ID] = map[string]string{}
	}
	for _, subject := range resolved.Items {
		its := map[string]string{}
		for _, tag := range subject.Items {
			its[tag.Key] = tag.Value
		}
		out[subject.TargetID] = its
	}
	return out, nil
}
