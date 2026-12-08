// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const (
	// CoverageLatestLimit caps exact test/agent series per tenant.
	CoverageLatestLimit = 5000
	// CoverageRecentLimit is the high-water mark for recent observations. The
	// oldest 128 rows are removed at once to amortize the bounded age scan.
	CoverageRecentLimit = 2048
	coverageRecentTrim  = 128
)

var ErrInvalidCoverageObservation = errors.New("coverage evidence: invalid observation")

// CoverageObservation is the small, secret-free projection needed by the
// coverage and execution-cadence views. Full result details stay in the TSDB.
type CoverageObservation struct {
	TestID, AgentID, ProbeFamily, Target, ResultID, IntervalSeconds string
	ObservedAt                                                      time.Time
}

type CoverageEvidenceSnapshot struct {
	Latest, Recent    []CoverageObservation
	IncompleteThrough time.Time
	LatestTruncated   bool
}

type CoverageEvidenceRecords struct{}

func validCoverageObservation(o CoverageObservation) bool {
	_, testErr := uuid.Parse(o.TestID)
	_, agentErr := uuid.Parse(o.AgentID)
	return testErr == nil && agentErr == nil &&
		len(o.ProbeFamily) > 0 && len(o.ProbeFamily) <= 64 &&
		len(o.Target) <= 2048 && len(o.ResultID) > 0 && len(o.ResultID) <= 128 &&
		len(o.IntervalSeconds) <= 32 && !o.ObservedAt.IsZero() &&
		!o.ObservedAt.After(time.Now())
}

// Record writes only an observation whose exact test and agent are both owned
// by the scoped tenant. The tenant transaction, forced RLS, and write fences
// protect all three tables. A false return means an old/deleted test or agent
// was observed and no coverage evidence was accepted.
func (CoverageEvidenceRecords) Record(ctx context.Context, s tenancy.Scope, o CoverageObservation) (bool, error) {
	if !validCoverageObservation(o) {
		return false, ErrInvalidCoverageObservation
	}
	var owned bool
	err := s.Q.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM tests t JOIN agents a ON a.tenant_id = t.tenant_id
		WHERE t.tenant_id = $1::uuid AND t.id = $2::uuid AND a.id = $3::uuid
	)`, s.Tenant.String(), o.TestID, o.AgentID).Scan(&owned)
	if err != nil || !owned {
		return false, err
	}
	_, err = s.Q.Exec(ctx, `INSERT INTO coverage_evidence_state (tenant_id)
		VALUES ($1::uuid) ON CONFLICT (tenant_id) DO NOTHING`, s.Tenant.String())
	if err != nil {
		return false, err
	}
	var recentCount int
	err = s.Q.QueryRow(ctx, `SELECT recent_count FROM coverage_evidence_state
		WHERE tenant_id = $1::uuid FOR UPDATE`, s.Tenant.String()).Scan(&recentCount)
	if err != nil {
		return false, err
	}
	var replayed bool
	if err := s.Q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM coverage_evidence_recent
		WHERE tenant_id=$1::uuid AND result_id=$2)`, s.Tenant.String(), o.ResultID).Scan(&replayed); err != nil {
		return false, err
	}
	if replayed {
		return true, nil // never refresh recency from a broker replay
	}
	// The state row serializes bounded retention across replicas. Old deliveries
	// enter the recent ring once but cannot roll back the latest-series row.
	updated, err := s.Q.Exec(ctx, `UPDATE coverage_evidence_latest
		SET probe_family=$4, target=$5, observed_at=$6, result_id=$7, interval_seconds=$8
		WHERE tenant_id=$1::uuid AND test_id=$2::uuid AND agent_id=$3::uuid
		  AND observed_at <= $6`, s.Tenant.String(), o.TestID, o.AgentID,
		o.ProbeFamily, o.Target, o.ObservedAt, o.ResultID, o.IntervalSeconds)
	if err != nil {
		return false, err
	}
	if updated.RowsAffected() == 0 {
		_, err = s.Q.Exec(ctx, `INSERT INTO coverage_evidence_latest
			(tenant_id, test_id, agent_id, probe_family, target, observed_at, result_id, interval_seconds)
			VALUES ($1::uuid,$2::uuid,$3::uuid,$4,$5,$6,$7,$8)
			ON CONFLICT (tenant_id, test_id, agent_id) DO NOTHING`, s.Tenant.String(), o.TestID,
			o.AgentID, o.ProbeFamily, o.Target, o.ObservedAt, o.ResultID, o.IntervalSeconds)
		if err != nil {
			return false, err
		}
	}
	// New test/agent series are rare; the count scan runs only when an insert
	// could have added one. The query's explicit tenant predicate backs RLS.
	if updated.RowsAffected() == 0 {
		// Retired definitions or agents must not consume the bounded series
		// budget forever. They confer no present coverage authority.
		if _, err := s.Q.Exec(ctx, `DELETE FROM coverage_evidence_latest e
			WHERE e.tenant_id=$1::uuid AND (
				NOT EXISTS (SELECT 1 FROM tests t WHERE t.tenant_id=e.tenant_id AND t.id=e.test_id)
				OR NOT EXISTS (SELECT 1 FROM agents a WHERE a.tenant_id=e.tenant_id AND a.id=e.agent_id)
			)`, s.Tenant.String()); err != nil {
			return false, err
		}
		var count int
		if err := s.Q.QueryRow(ctx, `SELECT count(*) FROM coverage_evidence_latest
			WHERE tenant_id=$1::uuid`, s.Tenant.String()).Scan(&count); err != nil {
			return false, err
		}
		if count > CoverageLatestLimit {
			_, err := s.Q.Exec(ctx, `DELETE FROM coverage_evidence_latest
				WHERE tenant_id=$1::uuid AND (test_id,agent_id) IN (
					SELECT test_id,agent_id FROM coverage_evidence_latest
					WHERE tenant_id=$1::uuid ORDER BY observed_at,test_id,agent_id LIMIT $2
				)`, s.Tenant.String(), count-CoverageLatestLimit)
			if err != nil {
				return false, err
			}
			if _, err := s.Q.Exec(ctx, `UPDATE coverage_evidence_state
				SET latest_truncated=true WHERE tenant_id=$1::uuid`, s.Tenant.String()); err != nil {
				return false, err
			}
		}
	}
	var inserted string
	err = s.Q.QueryRow(ctx, `INSERT INTO coverage_evidence_recent
		(tenant_id,result_id,test_id,agent_id,probe_family,target,observed_at,interval_seconds)
		VALUES ($1::uuid,$2,$3::uuid,$4::uuid,$5,$6,$7,$8)
		ON CONFLICT (tenant_id,result_id) DO NOTHING RETURNING result_id`, s.Tenant.String(),
		o.ResultID, o.TestID, o.AgentID, o.ProbeFamily, o.Target, o.ObservedAt,
		o.IntervalSeconds).Scan(&inserted)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil // broker redelivery: no duplicate cadence round
	}
	if err != nil {
		return false, err
	}
	recentCount++
	var evictedThrough *time.Time
	if recentCount >= CoverageRecentLimit {
		// Subject erasure can delete matching recent rows without touching this
		// non-subject watermark row. Reconcile at the high-water mark so the
		// next probe does not evict unrelated evidence on a stale count.
		if err := s.Q.QueryRow(ctx, `SELECT count(*) FROM coverage_evidence_recent
			WHERE tenant_id=$1::uuid`, s.Tenant.String()).Scan(&recentCount); err != nil {
			return false, err
		}
	}
	if recentCount >= CoverageRecentLimit {
		rows, err := s.Q.Query(ctx, `DELETE FROM coverage_evidence_recent
			WHERE tenant_id=$1::uuid AND result_id IN (
				SELECT result_id FROM coverage_evidence_recent
				WHERE tenant_id=$1::uuid ORDER BY observed_at,result_id LIMIT $2
			) RETURNING observed_at`, s.Tenant.String(), coverageRecentTrim)
		if err != nil {
			return false, err
		}
		removed := 0
		for rows.Next() {
			var at time.Time
			if err := rows.Scan(&at); err != nil {
				rows.Close()
				return false, err
			}
			removed++
			if evictedThrough == nil || at.After(*evictedThrough) {
				evictedThrough = &at
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return false, err
		}
		rows.Close()
		recentCount -= removed
	}
	_, err = s.Q.Exec(ctx, `UPDATE coverage_evidence_state
		SET recent_count=$2, recent_evicted_through=GREATEST(recent_evicted_through,$3)
		WHERE tenant_id=$1::uuid`, s.Tenant.String(), recentCount, evictedThrough)
	return err == nil, err
}

// Snapshot reads both bounded partitions under one tenant transaction. Any
// database error is returned so the API can answer 503 instead of guessing.
func (CoverageEvidenceRecords) Snapshot(ctx context.Context, s tenancy.Scope) (CoverageEvidenceSnapshot, error) {
	var out CoverageEvidenceSnapshot
	var startedAt time.Time
	var evictedThrough *time.Time
	err := s.Q.QueryRow(ctx, `SELECT started_at,recent_evicted_through,latest_truncated
		FROM coverage_evidence_state WHERE tenant_id=$1::uuid`, s.Tenant.String()).Scan(
		&startedAt, &evictedThrough, &out.LatestTruncated)
	if errors.Is(err, pgx.ErrNoRows) {
		// A new tenant legitimately has no state. Rows without their watermark
		// are corruption, not proof that no result ever ran: fail the read.
		var rowsWithoutState bool
		if err := s.Q.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM coverage_evidence_latest WHERE tenant_id=$1::uuid
			UNION ALL
			SELECT 1 FROM coverage_evidence_recent WHERE tenant_id=$1::uuid
		)`, s.Tenant.String()).Scan(&rowsWithoutState); err != nil {
			return out, apierror.Unavailable("coverage evidence watermark is unavailable").Wrap(err)
		}
		if rowsWithoutState {
			return out, apierror.Unavailable("coverage evidence rows exist without tenant watermark")
		}
		// No accepted result means that no complete historical cadence window
		// has yet been observed for this tenant.
		out.IncompleteThrough = time.Now().UTC()
		return out, nil
	}
	if err != nil {
		return out, apierror.Unavailable("coverage evidence watermark is unavailable").Wrap(err)
	}
	out.IncompleteThrough = startedAt
	if evictedThrough != nil && evictedThrough.After(startedAt) {
		out.IncompleteThrough = *evictedThrough
	}
	for _, query := range []struct {
		statement string
		dest      *[]CoverageObservation
	}{
		{`SELECT test_id::text,agent_id::text,probe_family,target,result_id,interval_seconds,observed_at
			FROM coverage_evidence_latest WHERE tenant_id=$1::uuid
			ORDER BY observed_at DESC,test_id,agent_id LIMIT $2`, &out.Latest},
		{`SELECT test_id::text,agent_id::text,probe_family,target,result_id,interval_seconds,observed_at
			FROM coverage_evidence_recent WHERE tenant_id=$1::uuid
			ORDER BY observed_at,test_id,agent_id LIMIT $2`, &out.Recent},
	} {
		limit := CoverageLatestLimit
		if query.dest == &out.Recent {
			limit = CoverageRecentLimit
		}
		rows, err := s.Q.Query(ctx, query.statement, s.Tenant.String(), limit)
		if err != nil {
			return CoverageEvidenceSnapshot{}, apierror.Unavailable("coverage evidence rows are unavailable").Wrap(err)
		}
		for rows.Next() {
			var o CoverageObservation
			if err := rows.Scan(&o.TestID, &o.AgentID, &o.ProbeFamily, &o.Target,
				&o.ResultID, &o.IntervalSeconds, &o.ObservedAt); err != nil {
				rows.Close()
				return CoverageEvidenceSnapshot{}, apierror.Unavailable("coverage evidence row is invalid").Wrap(err)
			}
			*query.dest = append(*query.dest, o)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return CoverageEvidenceSnapshot{}, apierror.Unavailable("coverage evidence rows are unavailable").Wrap(err)
		}
		rows.Close()
	}
	return out, nil
}
