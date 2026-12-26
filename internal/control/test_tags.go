// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"

	gouuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tags"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const (
	maxTestTags = 50
	// The network of a tenant that has named none so far.
	firstSiteLabel, firstVRFLabel = "Main", "default"
)

type testTagsRequest struct {
	Tags      map[string]string `json:"tags"`
	ContextID string            `json:"context_id"`
}

type testTags struct {
	TestID    string            `json:"test_id"`
	ContextID string            `json:"context_id,omitempty"`
	Tags      map[string]string `json:"tags"`
}

// handleSetTestTags gives a test the tags that somebody chose, and takes the others that were given
// by hand off. What used to be five calls is one: the network that a tag is kept in, the keys, and
// the values. Everything is saved together with its audit records, or nothing.
func (s *Server) handleSetTestTags(w http.ResponseWriter, r *http.Request) error {
	testID := r.PathValue("id")
	if _, err := gouuid.Parse(testID); err != nil {
		return apierror.NotFound("test not found")
	}
	var req testTagsRequest
	if err := decodeJSONLimit(r, 4*tags.MaxValueInputBytes, &req); err != nil {
		return err
	}
	if req.Tags == nil || len(req.Tags) > maxTestTags {
		return apierror.Validation("tags must be an object of at most 50 keys and values; {} takes every tag off")
	}
	tenantID, err := s.authorizeTagMutation(r, "")
	if err != nil {
		return err
	}
	var place store.TestPlace
	err = s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) (err error) {
		place, err = (store.TestTags{}).Place(ctx, sc, testID)
		return err
	})
	if err == nil {
		place, err = s.authorizeTestPlace(r, tenantID, req, place)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return apierror.NotFound("test not found")
	}
	if err != nil {
		return err
	}
	out := testTags{TestID: testID, ContextID: place.ContextID, Tags: map[string]string{}}
	if len(req.Tags) == 0 && !place.Bound { // it has none, and needs no network for that
		out.ContextID = ""
		writeJSON(w, http.StatusOK, out)
		return nil
	}
	err = s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		now, err := (store.TestTags{}).Place(ctx, sc, testID)
		if err != nil {
			return err
		}
		if now.Bound && now.ContextID != place.ContextID || !now.Bound && place.Bound {
			return apierror.Conflict("the test was put into another network meanwhile; try again")
		}
		if !now.Bound {
			if place.ContextID == "" { // twenty calls at once, and each wants to make the first network
				if now, err = (store.TestTags{}).PlaceForFirst(ctx, sc, testID); err != nil {
					return err
				}
			}
			if out.ContextID, err = s.putTestIntoNetwork(ctx, sc, r, testID, cmp.Or(place.ContextID, now.ContextID)); err != nil {
				return err
			}
		}
		return s.replaceTestTags(ctx, sc, r, out.ContextID, testID, req.Tags)
	})
	if err != nil {
		if _, said := apierror.As(err); said {
			return err
		}
		return tagAssignmentAPIError(err)
	}
	maps.Copy(out.Tags, req.Tags)
	writeJSON(w, http.StatusOK, out)
	return nil
}

// authorizeTestPlace settles which network the test is or goes into, and checks the rights there: tags.write, and
// test.write to put a test into it. Where the tenant has no network, the first is made for the test, which needs no more
// than that: a pipeline that tags its tests need not be able to manage agents (D-646).
func (s *Server) authorizeTestPlace(r *http.Request, tenantID string, req testTagsRequest, place store.TestPlace) (store.TestPlace, error) {
	switch {
	case place.Bound && req.ContextID != "" && req.ContextID != place.ContextID:
		return place, apierror.Conflict("the test is in another network; leave context_id out to keep it there")
	case place.Bound:
	case req.ContextID != "":
		place.ContextID = req.ContextID
	case place.Several:
		return place, apierror.Validation("this tenant has several networks: name the one that the test is in with context_id")
	}
	if len(req.Tags) == 0 && !place.Bound {
		return place, nil
	}
	if place.ContextID == "" {
		attributes, err := store.EntityContextAttributes(tenantID, firstSiteLabel, firstVRFLabel)
		if err != nil {
			return place, entityAdminError(err)
		}
		return place, s.authorize(r.Context(), auth.PrincipalFrom(r.Context()), permTestWrite, auth.RBACGlobal, entityContextResource(attributes))
	}
	if _, err := s.authorizeTagContext(r, place.ContextID, permTagsWrite); err != nil {
		return place, err
	}
	if !place.Bound {
		_, err := s.authorizeTagContext(r, place.ContextID, permTestWrite)
		return place, err
	}
	return place, nil
}

// putTestIntoNetwork makes the tenant's first network when there is none.
func (s *Server) putTestIntoNetwork(ctx context.Context, sc tenancy.Scope, r *http.Request, testID, contextID string) (string, error) {
	if contextID == "" {
		made, err := store.NewEntityRegistry(s.pool).CreateEntityContext(ctx, sc, firstSiteLabel, firstVRFLabel)
		if err != nil {
			return "", entityAdminError(err)
		}
		contextID = made.ContextID
		if err := s.recordAudit(ctx, sc, r, "entity.context.created", contextID, map[string]any{
			"site_id": made.SiteID, "vrf_id": made.VRFID, "site_label": made.SiteLabel, "vrf_label": made.VRFLabel}); err != nil {
			return "", err
		}
	}
	return contextID, (store.TestTags{}).Bind(ctx, sc, testID, contextID)
}

// replaceTestTags makes the test's own tags those that are wanted. Tags from rules and imports stay.
func (s *Server) replaceTestTags(ctx context.Context, sc tenancy.Scope, r *http.Request, contextID, testID string, wanted map[string]string) error {
	have, err := (store.TestTags{}).Manual(ctx, sc, contextID, testID)
	if err != nil {
		return err
	}
	assignments := store.TagAssignments{}
	left := maps.Clone(wanted)
	var removed []string
	for _, tag := range have {
		value, keep := left[tag.Key]
		delete(left, tag.Key)
		switch {
		case !keep:
			removed = append(removed, tag.Key)
			err = assignments.DeleteManual(ctx, sc, contextID, tag.AssignmentID)
		case value != tag.Value:
			_, err = assignments.UpdateManual(ctx, sc, tag.AssignmentID, testTagInput(sc, contextID, tag.TagID, testID, value))
		}
		if err != nil {
			return err
		}
	}
	if len(left) > 0 {
		keys, err := s.tagKeys(ctx, sc, r, slices.Sorted(maps.Keys(left)))
		if err != nil {
			return err
		}
		for key, value := range left {
			if _, err := assignments.CreateManual(ctx, sc, testTagInput(sc, contextID, keys[key], testID, value)); err != nil {
				return err
			}
		}
	}
	return s.recordAudit(ctx, sc, r, "test.tags.updated", testID, map[string]any{
		"context_id": contextID, "keys": slices.Sorted(maps.Keys(wanted)), "removed": removed})
}

// keepTestTags puts a test that got another target back where it was, with its tags. The database takes it out of its
// network then, because the path to the new target may be somebody else's. Without its tags the test left the rules, the
// boards and the release gate that find it by them, and nobody was told (DPR-1436).
func (s *Server) keepTestTags(ctx context.Context, sc tenancy.Scope, r *http.Request, testID string, before store.TaggedTest) error {
	if len(before.Tags) == 0 {
		return nil
	}
	now, err := (store.TestTags{}).Place(ctx, sc, testID)
	if err != nil || now.Bound {
		return err
	}
	if err := (store.TestTags{}).Bind(ctx, sc, testID, before.ContextID); err != nil {
		return tagAssignmentAPIError(err)
	}
	wanted := make(map[string]string, len(before.Tags))
	for _, tag := range before.Tags {
		wanted[tag.Key] = tag.Value
	}
	return s.replaceTestTags(ctx, sc, r, before.ContextID, testID, wanted)
}

func testTagInput(sc tenancy.Scope, contextID, tagID, testID, value string) store.ManualTagAssignmentInput {
	return store.ManualTagAssignmentInput{Scope: tags.Scope{TenantID: sc.Tenant.String(), ContextID: contextID},
		TagID: tagID, TargetKind: "test", TargetID: testID, Value: value}
}

// tagKeys returns the ID of each key, and defines those that are new.
func (s *Server) tagKeys(ctx context.Context, sc tenancy.Scope, r *http.Request, wanted []string) (map[string]string, error) {
	known, err := (store.TagDefinitions{}).ListBounded(ctx, sc, flowstore.ExplorerQueryBudget(s.flowStore).MemoryBytes/4)
	if err != nil {
		return nil, tagDefinitionAPIError(err)
	}
	ids := map[string]string{}
	for _, definition := range known {
		ids[definition.Key] = definition.ID
	}
	for _, key := range wanted {
		if ids[key] != "" {
			continue
		}
		made, err := (store.TagDefinitions{}).Create(ctx, sc, key)
		if err != nil {
			return nil, tagDefinitionAPIError(err)
		}
		if err := s.recordAudit(ctx, sc, r, "tag.definition.created", made.ID, map[string]any{"key": key}); err != nil {
			return nil, err
		}
		ids[key] = made.ID
	}
	return ids, nil
}
