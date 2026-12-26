// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// TestTags holds what a test needs to carry tags. A tag is kept for a test within a network (a
// routing context), so the test has to be in one.
type TestTags struct{}

// TestPlace is the network that a test is in, or could be put into.
type TestPlace struct {
	ContextID string // the one that it is in, or else the only one there is
	Bound     bool   // it is in ContextID already
	Several   bool   // the tenant has more than one, so somebody has to say which
}

// Place finds it. The test stays locked until the transaction ends, so that a second caller cannot
// put it into another network meanwhile. A test that does not exist is pgx.ErrNoRows.
func (TestTags) Place(ctx context.Context, sc tenancy.Scope, testID string) (p TestPlace, err error) {
	tenant := sc.Tenant.String()
	var bound *string
	if err := sc.Q.QueryRow(ctx, `SELECT (SELECT c.context_id::text FROM entity_test_contexts c WHERE c.tenant_id=t.tenant_id AND c.test_id=t.id)
		FROM tests t WHERE t.tenant_id=$1 AND t.id=$2 FOR UPDATE`, tenant, testID).Scan(&bound); err != nil {
		return p, err
	}
	if bound != nil {
		return TestPlace{ContextID: *bound, Bound: true}, nil
	}
	rows, err := sc.Q.Query(ctx, `SELECT id::text FROM entity_contexts WHERE tenant_id=$1 ORDER BY created_at, id LIMIT 2`, tenant)
	if err != nil {
		return p, err
	}
	networks, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(networks) == 0 {
		return p, err
	}
	return TestPlace{ContextID: networks[0], Several: len(networks) > 1}, nil
}

// Tagged is the network that a test is in, or "", and the tags that people gave it there.
func (TestTags) Tagged(ctx context.Context, sc tenancy.Scope, testID string) (t TaggedTest, err error) {
	place, err := TestTags{}.Place(ctx, sc, testID)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !place.Bound {
		return t, nil
	}
	if err != nil {
		return t, err
	}
	t.ContextID = place.ContextID
	t.Tags, err = TestTags{}.Manual(ctx, sc, place.ContextID, testID)
	return t, err
}

// TaggedTest is where a test is, and what people call it there.
type TaggedTest struct {
	ContextID string
	Tags      []TestTag
}

// PlaceForFirst waits for whoever makes the tenant's first network, and then looks again.
func (TestTags) PlaceForFirst(ctx context.Context, sc tenancy.Scope, testID string) (TestPlace, error) {
	if _, err := sc.Q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('first_network:' || $1, 0))`, sc.Tenant.String()); err != nil {
		return TestPlace{}, err
	}
	return TestTags{}.Place(ctx, sc, testID)
}

// Bind puts the test into a network for its tags. It gives the test no say over which network the
// hops of a path are in: that needs AssignPathTestContext, where one test speaks for a destination.
func (TestTags) Bind(ctx context.Context, sc tenancy.Scope, testID, contextID string) error {
	_, err := sc.Q.Exec(ctx, `INSERT INTO entity_test_contexts (tenant_id,test_id,context_id) VALUES ($1,$2,$3)
		ON CONFLICT (tenant_id,test_id) DO NOTHING`, sc.Tenant.String(), testID, contextID)
	return tagAssignmentError(err)
}

// TestTag is one tag that somebody gave the test by hand.
type TestTag struct {
	Key, AssignmentID, TagID, Value string
}

// Manual returns them. Tags from rules and imports are not among them.
func (TestTags) Manual(ctx context.Context, sc tenancy.Scope, contextID, testID string) ([]TestTag, error) {
	rows, err := sc.Q.Query(ctx, `SELECT d.key, a.id::text, a.tag_id::text, a.value
		FROM tenant_tag_assignments a JOIN tenant_tag_definitions d ON d.tenant_id=a.tenant_id AND d.id=a.tag_id
		WHERE a.tenant_id=$1 AND a.context_id=$2 AND a.test_id=$3 AND a.source='manual' ORDER BY d.key`,
		sc.Tenant.String(), contextID, testID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[TestTag])
}
