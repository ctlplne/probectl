// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package billing

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ctlplne/probectl/internal/tenancy"
)

type billingQueryRow struct {
	values []any
	err    error
}

func (r billingQueryRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != len(r.values) {
		return errors.New("billing fixture: wrong scan width")
	}
	for i := range dest {
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(r.values[i]))
	}
	return nil
}

type billingQueryRecorder struct {
	sql  string
	args []any
	row  pgx.Row
	err  error
}

func (q *billingQueryRecorder) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	q.sql, q.args = sql, args
	return q.row
}

func (q *billingQueryRecorder) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	q.sql, q.args = sql, args
	return pgconn.NewCommandTag("SELECT 1"), q.err
}

func (*billingQueryRecorder) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("billing fixture: unexpected multi-row query")
}

func TestPSAJournalReadsBindTenantAndTreatOnlyMissingRowsAsAbsent(t *testing.T) {
	const tenant = tenancy.ID("00000000-0000-4000-8000-000000000001")
	q := &billingQueryRecorder{row: billingQueryRow{values: []any{int64(42), int64(3), int64(5), int32(7), int32(12), int32(13)}}}
	scope := tenancy.Scope{Tenant: tenant, Q: q}
	claim, err := readHaloSync(t.Context(), scope)
	if err != nil || claim == nil || claim.Tenant != tenant || claim.Sequence != 42 ||
		claim.Counts != (PSAQuantities{Devices: 3, Agents: 5}) ||
		claim.Subscriptions != (HaloSubscriptions{CustomerID: 7, DevicesSubscription: 12, AgentsSubscription: 13}) {
		t.Fatalf("Halo claim lost its bound tenant or persisted mapping: %+v, %v", claim, err)
	}
	if !strings.Contains(q.sql, "WHERE tenant_id=$1") || len(q.args) != 1 || q.args[0] != tenant.String() {
		t.Fatal("Halo pending lookup did not bind the tenant in SQL")
	}
	q.row = billingQueryRow{err: pgx.ErrNoRows}
	if absent, err := readHaloSync(t.Context(), scope); absent != nil || err != nil {
		t.Fatalf("missing Halo claim must be absent: %+v, %v", absent, err)
	}
	denied := errors.New("database denied read")
	q.row = billingQueryRow{err: denied}
	if absent, err := readHaloSync(t.Context(), scope); absent != nil || !errors.Is(err, denied) {
		t.Fatalf("denied Halo lookup must fail closed: %+v, %v", absent, err)
	}

	key := autotaskAdjustmentKey{CompanyID: 7, ContractID: 8, ContractServiceID: 9}
	effective := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	q.row = billingQueryRow{values: []any{int64(43), effective, int64(3), int64(5)}}
	autotask, err := readAutotaskAdjustment(t.Context(), scope, key)
	if err != nil || autotask == nil || autotask.Tenant != tenant || autotask.Key != key || autotask.Sequence != 43 ||
		!autotask.EffectiveAt.Equal(effective) || autotask.Previous != 3 || autotask.Desired != 5 {
		t.Fatalf("Autotask claim lost its bound tenant or mapping: %+v, %v", autotask, err)
	}
	if !strings.Contains(q.sql, "WHERE tenant_id=$1") || len(q.args) != 4 || q.args[0] != tenant.String() ||
		q.args[1] != key.CompanyID || q.args[2] != key.ContractID || q.args[3] != key.ContractServiceID {
		t.Fatal("Autotask pending lookup did not bind tenant and contract key in SQL")
	}
	q.row = billingQueryRow{err: pgx.ErrNoRows}
	if absent, err := readAutotaskAdjustment(t.Context(), scope, key); absent != nil || err != nil {
		t.Fatalf("missing Autotask claim must be absent: %+v, %v", absent, err)
	}
	q.row = billingQueryRow{err: denied}
	if absent, err := readAutotaskAdjustment(t.Context(), scope, key); absent != nil || !errors.Is(err, denied) {
		t.Fatalf("denied Autotask lookup must fail closed: %+v, %v", absent, err)
	}
}

func TestPSAInventoryAndJournalLockBindTenant(t *testing.T) {
	const tenant = tenancy.ID("00000000-0000-4000-8000-000000000002")
	q := &billingQueryRecorder{row: billingQueryRow{values: []any{int64(2), int64(3)}}}
	scope := tenancy.Scope{Tenant: tenant, Q: q}
	counts, err := psaInventory(t.Context(), scope)
	if err != nil || counts != (PSAQuantities{Devices: 2, Agents: 3}) ||
		!strings.Contains(q.sql, "WHERE src.tenant_id = $1") || len(q.args) != 1 || q.args[0] != tenant.String() {
		t.Fatalf("PSA inventory did not bind one tenant: %+v, %v", counts, err)
	}
	denied := errors.New("database denied inventory")
	q.row = billingQueryRow{err: denied}
	if _, err := psaInventory(t.Context(), scope); !errors.Is(err, denied) {
		t.Fatalf("denied inventory must fail closed: %v", err)
	}
	if err := lockPSAJournal(t.Context(), scope); err != nil || len(q.args) != 1 || q.args[0] != tenant.String() {
		t.Fatalf("PSA writer lock did not bind tenant: %v", err)
	}
	q.err = denied
	if err := lockPSAJournal(t.Context(), scope); !errors.Is(err, denied) {
		t.Fatalf("denied writer lock must fail closed: %v", err)
	}
}

func TestHaloJournalRejectsUnboundClaimBeforeDatabaseAccess(t *testing.T) {
	const tenant = tenancy.ID("00000000-0000-4000-8000-000000000003")
	journal := haloSyncJournal{}
	if claim, err := journal.reserve(t.Context(), &HaloBillingWriter{tenant: tenant.String()}, PSAQuantities{}); claim != nil || !errors.Is(err, tenancy.ErrNoTenant) {
		t.Fatalf("unbound reserve reached storage: %+v, %v", claim, err)
	}
	bound := tenancy.WithTenant(t.Context(), tenant)
	if closed, err := journal.resolve(bound, pendingHaloSync{Tenant: "foreign", Sequence: 4}, "confirmed"); closed || !errors.Is(err, tenancy.ErrNoTenant) {
		t.Fatalf("foreign claim reached storage: %v, %v", closed, err)
	}
	if closed, err := journal.resolve(bound, pendingHaloSync{Tenant: tenant, Sequence: 4}, "bogus"); closed || err == nil {
		t.Fatalf("invalid outcome reached storage: %v, %v", closed, err)
	}
	if closed, err := journal.resolve(bound, pendingHaloSync{Tenant: tenant}, "confirmed"); closed || !errors.Is(err, tenancy.ErrNoTenant) {
		t.Fatalf("zero-sequence claim reached storage: %v, %v", closed, err)
	}
}

func TestPSADestinationIdentityAndServiceQuantityStayBound(t *testing.T) {
	for _, tc := range []struct {
		origin string
		want   string
		err    bool
	}{
		{"https://HALO.EXAMPLE.INVALID.:0443/path", "halo.example.invalid:443", false},
		{"https://halo.example.invalid:0", "", true},
		{"https://halo.example.invalid:65536", "", true},
		{"https://", "", true},
	} {
		got, err := psaOriginKey(tc.origin)
		if got != tc.want || (err != nil) != tc.err {
			t.Fatalf("PSA origin %q: got %q, %v", tc.origin, got, err)
		}
	}
	reader := &AutotaskBillingReader{mapping: AutotaskContractMapping{DevicesServiceID: 12, AgentsServiceID: 13}}
	counts := PSAQuantities{Devices: 2, Agents: 3}
	if reader.serviceQuantity(12, counts) != 2 || reader.serviceQuantity(13, counts) != 3 {
		t.Fatal("Autotask device and agent service quantities crossed")
	}
}

func TestPSASyncRefusesMissingTenantStore(t *testing.T) {
	worker, err := NewPSASync(PSAConfigurations{}, nil, func() bool { return true }, nil, nil)
	if worker != nil || err == nil {
		t.Fatalf("PSA worker accepted a missing tenant storage boundary: %+v, %v", worker, err)
	}
}
