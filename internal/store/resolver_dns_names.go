// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Resolver name bounds (FX-48, F45). A tenant keeps at most
// MaxResolverDNSNamesPerDay distinct registered domains a day; once a day is
// full, names already counted keep counting and new ones are left out, so the
// busiest names, which arrive early and often, stay. A counted minute is
// remembered for ResolverDNSNameMinuteKeep, longer than a listener resends.
const (
	MaxResolverDNSNamesPerDay = 10_000
	ResolverDNSNameMinuteKeep = 4 * time.Hour
)

var errResolverDNSNames = errors.New("invalid resolver DNS name minute")

// ResolverDNSNameCount is one registered domain's lookups: in a minute when
// recorded, summed over the kept days when read.
type ResolverDNSNameCount struct {
	Domain   string    `json:"domain"`
	Lookups  int64     `json:"lookups"`
	LastSeen time.Time `json:"last_seen"`
}

// ResolverDNSNameReceipt says what one recorded minute changed. Counted is
// false when the minute had already been counted; Left counts the new names a
// full day left out.
type ResolverDNSNameReceipt struct {
	Counted bool
	Names   int
	Left    int
}

// ResolverDNSNames keeps a tenant's daily counts of the registered domains its
// bound resolvers answered. Every call runs in the caller's tenant scope: RLS
// and the tenant_id predicate both bound it.
type ResolverDNSNames struct{}

// RecordMinute adds one resolver minute's per-domain counts to the tenant's
// UTC day of that minute, at most once per resolver source and minute, and
// first prunes the tenant's expired rows. keep is how long the day's counts
// are kept; it must be positive. counts must hold distinct, non-empty domains.
func (ResolverDNSNames) RecordMinute(ctx context.Context, sc tenancy.Scope, sourceRef string, minute time.Time,
	counts []ResolverDNSNameCount, keep time.Duration) (ResolverDNSNameReceipt, error) {
	minute = minute.UTC()
	if sourceRef == "" || keep <= 0 || len(counts) == 0 || !minute.Equal(minute.Truncate(time.Minute)) {
		return ResolverDNSNameReceipt{}, errResolverDNSNames
	}
	tenant := sc.Tenant.String()
	if err := (ResolverDNSNames{}).DeleteExpired(ctx, sc); err != nil {
		return ResolverDNSNameReceipt{}, err
	}
	tag, err := sc.Q.Exec(ctx, `INSERT INTO resolver_dns_name_minutes (tenant_id, source_digest, minute_start, expires_at)
		VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
		tenant, crypto.Hash([]byte(sourceRef)), minute, minute.Add(ResolverDNSNameMinuteKeep))
	if err != nil {
		return ResolverDNSNameReceipt{}, mapWriteErr("resolver_dns_name_minutes", err)
	}
	if tag.RowsAffected() == 0 {
		return ResolverDNSNameReceipt{}, nil
	}
	// One writer per tenant at a time, so two resolvers' minutes cannot both
	// pass the day's budget check.
	if _, err := sc.Q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('resolver_dns_names:' || $1, 0))`, tenant); err != nil {
		return ResolverDNSNameReceipt{}, err
	}
	day := minute.Truncate(24 * time.Hour)
	admitted, left, err := admitResolverDNSNames(ctx, sc, day, counts)
	if err != nil {
		return ResolverDNSNameReceipt{}, err
	}
	domains, lookups, seen := make([]string, len(admitted)), make([]int64, len(admitted)), make([]time.Time, len(admitted))
	for i, c := range admitted {
		domains[i], lookups[i], seen[i] = c.Domain, c.Lookups, c.LastSeen.UTC()
	}
	if _, err := sc.Q.Exec(ctx, `INSERT INTO resolver_dns_names (tenant_id, day, domain, lookups, last_seen, expires_at)
		SELECT $1, $2::date, d, n, s, $6 FROM unnest($3::text[], $4::bigint[], $5::timestamptz[]) AS u(d, n, s)
		ON CONFLICT (tenant_id, day, domain) DO UPDATE
		   SET lookups = resolver_dns_names.lookups + EXCLUDED.lookups,
		       last_seen = greatest(resolver_dns_names.last_seen, EXCLUDED.last_seen),
		       expires_at = EXCLUDED.expires_at`,
		tenant, day, domains, lookups, seen, day.Add(keep)); err != nil {
		return ResolverDNSNameReceipt{}, mapWriteErr("resolver_dns_names", err)
	}
	return ResolverDNSNameReceipt{Counted: true, Names: len(admitted), Left: left}, nil
}

// admitResolverDNSNames keeps every name the day already counts and, while the
// day has room, the busiest new ones.
func admitResolverDNSNames(ctx context.Context, sc tenancy.Scope, day time.Time, counts []ResolverDNSNameCount) ([]ResolverDNSNameCount, int, error) {
	domains := make([]string, len(counts))
	for i, c := range counts {
		if c.Domain == "" || c.Lookups <= 0 {
			return nil, 0, errResolverDNSNames
		}
		domains[i] = c.Domain
	}
	var stored int
	if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM resolver_dns_names WHERE tenant_id = $1 AND day = $2::date`,
		sc.Tenant.String(), day).Scan(&stored); err != nil {
		return nil, 0, err
	}
	known := map[string]bool{}
	rows, err := sc.Q.Query(ctx, `SELECT domain FROM resolver_dns_names WHERE tenant_id = $1 AND day = $2::date AND domain = ANY($3::text[])`,
		sc.Tenant.String(), day, domains)
	if err != nil {
		return nil, 0, err
	}
	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err != nil {
			rows.Close()
			return nil, 0, err
		}
		known[domain] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	fresh := make([]ResolverDNSNameCount, 0, len(counts))
	admitted := make([]ResolverDNSNameCount, 0, len(counts))
	for _, c := range counts {
		if known[c.Domain] {
			admitted = append(admitted, c)
		} else {
			fresh = append(fresh, c)
		}
	}
	sort.SliceStable(fresh, func(i, j int) bool {
		if fresh[i].Lookups != fresh[j].Lookups {
			return fresh[i].Lookups > fresh[j].Lookups
		}
		return fresh[i].Domain < fresh[j].Domain
	})
	room := max(MaxResolverDNSNamesPerDay-stored, 0)
	if len(fresh) > room {
		admitted = append(admitted, fresh[:room]...)
		return admitted, len(fresh) - room, nil
	}
	return append(admitted, fresh...), 0, nil
}

// Top returns the tenant's busiest unexpired names, summed over the kept
// days, with at least minLookups lookups: busiest first, then by name.
func (ResolverDNSNames) Top(ctx context.Context, sc tenancy.Scope, limit int, minLookups int64) ([]ResolverDNSNameCount, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := sc.Q.Query(ctx, `SELECT domain, sum(lookups)::bigint AS n, max(last_seen)
		  FROM resolver_dns_names
		 WHERE tenant_id = $1 AND expires_at > statement_timestamp()
		 GROUP BY domain
		HAVING sum(lookups) >= $2
		 ORDER BY n DESC, domain
		 LIMIT $3`, sc.Tenant.String(), minLookups, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResolverDNSNameCount
	for rows.Next() {
		var c ResolverDNSNameCount
		if err := rows.Scan(&c.Domain, &c.Lookups, &c.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteExpired removes the tenant's expired names and counted minutes.
func (ResolverDNSNames) DeleteExpired(ctx context.Context, sc tenancy.Scope) error {
	tenant := sc.Tenant.String()
	if _, err := sc.Q.Exec(ctx, `DELETE FROM resolver_dns_names WHERE tenant_id = $1 AND expires_at <= statement_timestamp()`, tenant); err != nil {
		return err
	}
	_, err := sc.Q.Exec(ctx, `DELETE FROM resolver_dns_name_minutes WHERE tenant_id = $1 AND expires_at <= statement_timestamp()`, tenant)
	return err
}
