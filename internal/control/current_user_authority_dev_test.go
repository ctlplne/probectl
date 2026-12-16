// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// untouchedQuerier fails the test if the store is consulted at all.
type untouchedQuerier struct{ t *testing.T }

func (q untouchedQuerier) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	q.t.Fatal("the store was queried for a principal that is not a directory user")
	return pgconn.CommandTag{}, nil
}

func (q untouchedQuerier) Query(context.Context, string, ...any) (pgx.Rows, error) {
	q.t.Fatal("the store was queried for a principal that is not a directory user")
	return nil, nil
}

func (q untouchedQuerier) QueryRow(context.Context, string, ...any) pgx.Row {
	q.t.Fatal("the store was queried for a principal that is not a directory user")
	return nil
}

// Blind test U2: under the local dev sign-in, user-owned features (capacity
// agreements and every other directory-user authority read) answered 503
// "unavailable" because the dev user id is not a UUID. They now refuse with a
// 403 that says a directory user is needed, before touching the store.
func TestNonDirectoryPrincipalGetsAnHonestRefusal(t *testing.T) {
	tenant := tenancy.ID("00000000-0000-0000-0000-000000000001")
	ctx := tenancy.WithTenant(context.Background(), tenant)
	_, err := readCurrentUserAuthorityScope(ctx, tenancy.Scope{Tenant: tenant, Q: untouchedQuerier{t}}, "dev")
	e, ok := apierror.As(err)
	if !ok || e.Kind != apierror.KindForbidden || !strings.Contains(e.Error(), "directory user") {
		t.Fatalf("readCurrentUserAuthorityScope(dev) = %v, want a forbidden refusal naming the directory user", err)
	}
}
