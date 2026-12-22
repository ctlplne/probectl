// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package billing

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// JournalWindow is how long the journal remembers each counted event by itself.
// Older ones are covered by a checkpoint for their lane, so a replay is not
// counted again however late it comes.
const JournalWindow = 7 * 24 * time.Hour

const (
	journalPruneRows    = 10_000
	journalPruneBatches = 50
)

// eventSource says where a counted event sits in its broker's log. Events that
// come from no log, such as an answered question, have only an identity.
type eventSource struct {
	identity string
	lane     *string // "kafka:<topic>:<partition>" or "nats:<stream>"
	position *int64
	at       *time.Time // when the broker took it
}

// parseSource reads a delivery identity (bus.Message.DeliveryID).
func parseSource(eventID string) eventSource {
	src := eventSource{identity: eventID}
	if i := strings.LastIndexByte(eventID, '@'); i > 0 {
		if ms, err := strconv.ParseInt(eventID[i+1:], 10, 64); err == nil {
			at := time.UnixMilli(ms)
			src.identity, src.at = eventID[:i], &at
		}
	}
	if !strings.HasPrefix(src.identity, "kafka:") && !strings.HasPrefix(src.identity, "nats:") {
		return src
	}
	i := strings.LastIndexByte(src.identity, ':')
	position, err := strconv.ParseInt(src.identity[i+1:], 10, 64)
	if lane := src.identity[:i]; err == nil && position >= 0 && strings.Contains(lane, ":") {
		src.lane, src.position = &lane, &position
	}
	return src
}

// countedBefore reports whether a checkpoint covers the event. A record the
// broker took after the checkpoint's last event is new whatever its number: its
// topic was made anew. An hour allows for clocks that disagree.
func (src eventSource) countedBefore(ctx context.Context, q tenancy.Querier, tenantID string) (counted bool, err error) {
	if src.lane == nil {
		return false, nil
	}
	err = q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.usage_event_checkpoints
		WHERE tenant_id = $1::uuid AND source = $2 AND position >= $3
		  AND ($4::timestamptz IS NULL OR $4 <= counted_at + interval '1 hour'))`,
		tenantID, *src.lane, *src.position, src.at).Scan(&counted)
	return counted, err
}

// PruneJournal forgets the tenant's events counted before the given time and
// moves each lane's checkpoint over them.
func (s *PGStore) PruneJournal(ctx context.Context, tenantID string, before time.Time) (pruned int64, err error) {
	for range journalPruneBatches {
		var n int64
		if err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
			if _, err := q.Exec(ctx, `SELECT set_config('probectl.tenant_id', $1::uuid::text, true)`, tenantID); err != nil {
				return err
			}
			return q.QueryRow(ctx, `
				WITH old AS (
				  DELETE FROM public.usage_event_journal j USING (
				    SELECT event_hash FROM public.usage_event_journal
				     WHERE tenant_id = $1::uuid AND recorded_at < $2 ORDER BY recorded_at LIMIT $3) o
				   WHERE j.tenant_id = $1::uuid AND j.event_hash = o.event_hash
				  RETURNING j.source, j.position, j.recorded_at),
				moved AS (
				  INSERT INTO public.usage_event_checkpoints AS c (tenant_id, source, position, counted_at)
				  SELECT $1::uuid, source, max(position), max(recorded_at) FROM old WHERE source IS NOT NULL GROUP BY source
				  ON CONFLICT (tenant_id, source) DO UPDATE SET
				    position = greatest(c.position, excluded.position), counted_at = greatest(c.counted_at, excluded.counted_at))
				SELECT count(*) FROM old`, tenantID, before, journalPruneRows).Scan(&n)
		}); err != nil {
			return pruned, fmt.Errorf("billing: prune the usage journal: %w", err)
		}
		if pruned += n; n < journalPruneRows {
			break
		}
	}
	return pruned, nil
}
