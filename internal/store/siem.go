// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// SIEMDelivery is the per-tenant SIEM export cursor (S32, F26): the highest audit
// `seq` already forwarded to the operator's SIEM. The audit poller reads it on
// start and advances it only past delivered events, so a restart resumes without
// dropping (delivery is idempotent on the SIEM side regardless). RLS confines
// every row to the caller's tenant (F50).
//
// AUD-16: the row also carries a short-lived export CLAIM (claim_owner +
// claim_until). The poller POSTs a batch to the SIEM with NO transaction open
// (so a slow SIEM never holds a database connection), then advances the cursor
// in a short follow-up transaction. The claim is what serializes delivery across
// overlapping replicas during failover WITHOUT holding a txn across the network
// POST: a replica only forwards a page it holds the claim for, and the cursor
// advance is a compare-and-set on the last-exported position, so a page is never
// forwarded-and-committed twice and the cursor never advances past an event whose
// POST did not succeed (at-least-once).
type SIEMDelivery struct{}

// Cursor returns the tenant's last-forwarded audit seq (0 when none recorded).
func (SIEMDelivery) Cursor(ctx context.Context, s tenancy.Scope) (int64, error) {
	var seq int64
	err := s.Q.QueryRow(ctx,
		`SELECT last_seq FROM siem_delivery WHERE tenant_id = $1`, s.Tenant.String()).Scan(&seq)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return seq, nil
}

// Advance records seq as forwarded, monotonically (GREATEST) so an out-of-order
// call never rewinds the cursor. Production no longer calls it — the poller
// advances through ClaimPage + CommitCursor — but it remains the watermark
// setter the retention / isolation integration suites use to simulate SIEM
// export progress before asserting pruning (see dead_seams_allowlist.txt,
// alongside Cursor).
func (SIEMDelivery) Advance(ctx context.Context, s tenancy.Scope, seq int64) error {
	_, err := s.Q.Exec(ctx,
		`INSERT INTO siem_delivery (tenant_id, last_seq, updated_at)
		   VALUES ($1, $2, now())
		 ON CONFLICT (tenant_id)
		   DO UPDATE SET last_seq = GREATEST(siem_delivery.last_seq, EXCLUDED.last_seq),
		                 updated_at = now()`,
		s.Tenant.String(), seq)
	return err
}

// ClaimPage takes the tenant's export claim for owner and returns the current
// delivery cursor with held=true, so the caller may read and POST the next page.
// It grants the claim when the row is unclaimed, already owned by owner, or the
// prior owner's lease has expired; otherwise it leaves the existing claim in
// place and returns held=false (another replica is mid-flight — do not forward).
// The single conditional UPDATE takes the row lock for the duration of the
// caller's transaction, so two pollers calling it concurrently serialize and
// exactly one wins the claim. The claim itself is data that outlives the
// transaction, so it keeps serializing delivery while the POST runs with NO
// transaction open.
//
// Call this inside a SHORT read transaction that also reads the page; release
// that transaction before the network POST, then call CommitCursor (on success)
// or ReleaseClaim (nothing to send, or the POST failed).
func (SIEMDelivery) ClaimPage(ctx context.Context, s tenancy.Scope, owner string, lease time.Duration) (cursor int64, held bool, err error) {
	if owner == "" {
		return 0, false, errors.New("siem delivery claim requires an owner")
	}
	if _, err = s.Q.Exec(ctx,
		`INSERT INTO siem_delivery (tenant_id, last_seq, updated_at)
		 VALUES ($1, 0, now())
		 ON CONFLICT (tenant_id) DO NOTHING`, s.Tenant.String()); err != nil {
		return 0, false, err
	}
	leaseText := fmt.Sprintf("%d milliseconds", lease.Milliseconds())
	err = s.Q.QueryRow(ctx,
		`UPDATE siem_delivery
		    SET claim_owner = $2,
		        claim_until = now() + $3::interval,
		        updated_at  = now()
		  WHERE tenant_id = $1
		    AND (claim_owner IS NULL OR claim_owner = $2 OR claim_until < now())
		RETURNING last_seq`,
		s.Tenant.String(), owner, leaseText).Scan(&cursor)
	if errors.Is(err, pgx.ErrNoRows) {
		// The predicate failed: another owner holds an unexpired claim.
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return cursor, true, nil
}

// CommitCursor advances the cursor to `to` and clears owner's claim — but only
// if the stored cursor still equals `from` AND owner still holds the claim
// (compare-and-set). It returns committed=false when another actor moved the
// cursor or stole an expired claim; the caller then re-reads rather than
// rewinding. Because the caller invokes this ONLY after a successful batch POST,
// the cursor never advances past an event that was not delivered (at-least-once:
// a losing committer already delivered its page too, a duplicate the SIEM dedups
// on audit.seq). `to` must be greater than `from`.
func (SIEMDelivery) CommitCursor(ctx context.Context, s tenancy.Scope, owner string, from, to int64) (committed bool, err error) {
	if owner == "" {
		return false, errors.New("siem delivery commit requires an owner")
	}
	if to <= from {
		return false, fmt.Errorf("siem delivery cursor must advance: from=%d to=%d", from, to)
	}
	tag, err := s.Q.Exec(ctx,
		`UPDATE siem_delivery
		    SET last_seq    = $3,
		        claim_owner = NULL,
		        claim_until = NULL,
		        updated_at  = now()
		  WHERE tenant_id = $1
		    AND claim_owner = $2
		    AND last_seq = $4`,
		s.Tenant.String(), owner, to, from)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ReleaseClaim clears owner's claim without moving the cursor — used when there
// is nothing to forward, or the POST failed, so the next tick can retry the page
// immediately instead of waiting for the lease to expire. It is a no-op when the
// claim is held by someone else.
func (SIEMDelivery) ReleaseClaim(ctx context.Context, s tenancy.Scope, owner string) error {
	if owner == "" {
		return errors.New("siem delivery release requires an owner")
	}
	_, err := s.Q.Exec(ctx,
		`UPDATE siem_delivery
		    SET claim_owner = NULL,
		        claim_until = NULL,
		        updated_at  = now()
		  WHERE tenant_id = $1
		    AND claim_owner = $2`,
		s.Tenant.String(), owner)
	return err
}

// maxWaitingCount bounds how many audit records Waiting counts. "10000" then means that or more.
const maxWaitingCount = 10_000

// Waiting reports how many audit records the SIEM has still to accept, and how long the oldest waits.
func (SIEMDelivery) Waiting(ctx context.Context, s tenancy.Scope) (n int64, oldest time.Duration, err error) {
	var seconds float64
	err = s.Q.QueryRow(ctx, `
		SELECT count(*), coalesce(extract(epoch FROM now() - min(created_at)), 0)
		  FROM (SELECT created_at FROM audit_events
		         WHERE tenant_id = $1 AND seq > coalesce((SELECT last_seq FROM siem_delivery WHERE tenant_id = $1), 0)
		         ORDER BY seq LIMIT $2) waiting`,
		s.Tenant.String(), maxWaitingCount).Scan(&n, &seconds)
	return n, max(time.Duration(seconds*float64(time.Second)), 0), err
}

// SIEMQueue holds a tenant's security events until the SIEM has accepted them.
// Row security confines every row to the caller's tenant.
type SIEMQueue struct{}

// QueuedSIEMEvent is one event taken from the queue for delivery.
type QueuedSIEMEvent struct {
	Digest, Event []byte
	Attempts      int
	QueuedAt      time.Time
}

// Add queues an event unless limit events already wait, and reports whether
// there was room. An event that is already waiting is not queued twice.
func (SIEMQueue) Add(ctx context.Context, s tenancy.Scope, digest, event []byte, limit int) (room bool, err error) {
	err = s.Q.QueryRow(ctx, `
		WITH waiting AS (SELECT count(*) AS n FROM (SELECT 1 FROM siem_queue WHERE tenant_id = $1 LIMIT $4) q),
		     added AS (INSERT INTO siem_queue (tenant_id, digest, event)
		               SELECT $1, $2, $3 FROM waiting WHERE n < $4 ON CONFLICT DO NOTHING)
		SELECT n < $4 FROM waiting`, s.Tenant.String(), digest, event, limit).Scan(&room)
	return room, err
}

// Claim takes up to n due events, oldest first, and holds them for lease: until
// then no other replica takes them. A caller that dies gives them back.
func (SIEMQueue) Claim(ctx context.Context, s tenancy.Scope, n int, lease time.Duration) ([]QueuedSIEMEvent, error) {
	rows, err := s.Q.Query(ctx, `
		WITH due AS (SELECT digest FROM siem_queue WHERE tenant_id = $1 AND next_try_at <= now()
		              ORDER BY queued_at, digest LIMIT $2 FOR UPDATE SKIP LOCKED),
		     taken AS (UPDATE siem_queue q SET attempts = attempts + 1, next_try_at = now() + $3::interval
		                 FROM due WHERE q.tenant_id = $1 AND q.digest = due.digest
		            RETURNING q.digest, q.event, q.attempts, q.queued_at)
		SELECT digest, event, attempts, queued_at FROM taken ORDER BY queued_at, digest`,
		s.Tenant.String(), n, lease)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (e QueuedSIEMEvent, err error) {
		return e, row.Scan(&e.Digest, &e.Event, &e.Attempts, &e.QueuedAt)
	})
}

// Done removes events the SIEM accepted.
func (SIEMQueue) Done(ctx context.Context, s tenancy.Scope, digests [][]byte) error {
	_, err := s.Q.Exec(ctx, `DELETE FROM siem_queue WHERE tenant_id = $1 AND digest = ANY($2)`, s.Tenant.String(), digests)
	return err
}

// Retry gives claimed events back, to be tried again after wait.
func (SIEMQueue) Retry(ctx context.Context, s tenancy.Scope, digests [][]byte, wait time.Duration) error {
	_, err := s.Q.Exec(ctx, `UPDATE siem_queue SET next_try_at = now() + $3::interval WHERE tenant_id = $1 AND digest = ANY($2)`,
		s.Tenant.String(), digests, wait)
	return err
}

// Waiting reports how many events wait and how long the oldest has.
func (SIEMQueue) Waiting(ctx context.Context, s tenancy.Scope) (n int64, oldest time.Duration, err error) {
	var seconds float64
	err = s.Q.QueryRow(ctx, `SELECT count(*), coalesce(extract(epoch FROM now() - min(queued_at)), 0) FROM siem_queue WHERE tenant_id = $1`,
		s.Tenant.String()).Scan(&n, &seconds)
	return n, time.Duration(seconds * float64(time.Second)), err
}

// ProviderSIEMCursor returns the last provider audit sequence the provider's
// own SIEM accepted. It runs in a provider-scoped transaction.
func ProviderSIEMCursor(ctx context.Context, q tenancy.Querier) (int64, error) {
	var seq int64
	err := q.QueryRow(ctx, `SELECT last_seq FROM provider_siem_delivery WHERE singleton`).Scan(&seq)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return seq, err
}

// AdvanceProviderSIEMCursor moves the cursor forward, never back.
func AdvanceProviderSIEMCursor(ctx context.Context, q tenancy.Querier, seq int64) error {
	_, err := q.Exec(ctx, `INSERT INTO provider_siem_delivery (last_seq) VALUES ($1)
		ON CONFLICT (singleton) DO UPDATE SET last_seq = greatest(provider_siem_delivery.last_seq, excluded.last_seq), updated_at = now()`, seq)
	return err
}
