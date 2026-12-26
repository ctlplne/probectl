// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/bgp"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const MaxBGPVisibilityMonitors = 128

var (
	ErrBGPVisibilityInput    = errors.New("bgp visibility: invalid monitor or observation")
	ErrBGPVisibilityMissing  = errors.New("bgp visibility: monitor missing")
	ErrBGPVisibilityConflict = errors.New("bgp visibility: conflicting observation at an accepted source clock")
)

type BGPVisibility struct{}

type BGPVisibilityMonitor struct {
	ID                        string       `json:"id"`
	Prefix                    netip.Prefix `json:"prefix"`
	MinimumVisibleBasisPoints int          `json:"minimum_visible_basis_points"`
	AlertOnPartial            bool         `json:"alert_on_partial"`
	AlertOnLoss               bool         `json:"alert_on_loss"`
	// ExpectedOrigins are the networks that may announce the prefix or a part of it.
	// AlertOnOrigin reports any other one that does.
	ExpectedOrigins []uint32 `json:"expected_origins"`
	AlertOnOrigin   bool     `json:"alert_on_origin"`
	// AlertOnRPKIInvalid reports an announcement that breaks the signed route origins.
	AlertOnRPKIInvalid bool `json:"alert_on_rpki_invalid"`
	// AlertOnPath reports that one of the tenant's own routers reaches the prefix another way than before.
	AlertOnPath bool               `json:"alert_on_path"`
	Findings    []BGPOriginFinding `json:"findings"`
	Nearby      BGPNearbyRoutes    `json:"-"`
	CreatedAt   time.Time          `json:"created_at"`
}

// Tells says whether somebody asked to hear of anything about it.
func (m BGPVisibilityMonitor) Tells() bool {
	return m.AlertOnPartial || m.AlertOnLoss || m.AlertOnOrigin || m.AlertOnRPKIInvalid || m.AlertOnPath
}

// SeenSince says whether a public table has been compared with the tenant's prefixes since a time.
func (BGPVisibility) SeenSince(ctx context.Context, sc tenancy.Scope, since time.Time) (seen bool, err error) {
	err = sc.Q.QueryRow(ctx, `SELECT EXISTS (SELECT FROM bgp_visibility_points WHERE tenant_id = $1 AND observed_at >= $2 AND availability = 'available')`, sc.Tenant.String(), since).Scan(&seen)
	return seen, err
}

// BGPNearbyRoutes are the routes around a watched prefix and inside it, as of the last look.
type BGPNearbyRoutes struct {
	Larger *bgp.PublicNearbyRoute `json:"larger,omitempty"` // the smallest one around the prefix
	// Smaller holds the first MaxBGPNearbyRoutes of SmallerCount routes. SmallerMore says that
	// there are more than are counted.
	Smaller      []bgp.PublicNearbyRoute `json:"smaller,omitempty"`
	SmallerCount int                     `json:"smaller_count,omitempty"`
	SmallerMore  bool                    `json:"smaller_more,omitempty"`
}

// MaxBGPNearbyRoutes bounds the smaller routes that are kept with a watched prefix.
const MaxBGPNearbyRoutes = 20

// BGPOriginFinding is something wrong with the routes to a watched prefix, as of the last look.
type BGPOriginFinding struct {
	Kind      string       `json:"kind"` // "unexpected_origin", "rpki_invalid" or "no_route"
	Prefix    netip.Prefix `json:"prefix"`
	ASN       uint32       `json:"asn"`
	Collector string       `json:"collector"`
	// Router is the tenant's own router that saw it. It is empty for a collector of a public table.
	Router string    `json:"router,omitempty"`
	Peers  int       `json:"peers"`
	Since  time.Time `json:"since"`
	// Told says that it was reported, so that a lasting problem is reported once.
	Told bool `json:"told"`
}

const (
	BGPUnexpectedOrigin = "unexpected_origin"
	BGPRPKIInvalid      = "rpki_invalid"
	// BGPNoRoute is a prefix that a router had a route to, and has none any more.
	BGPNoRoute = "no_route"
)

// MaxBGPExpectedOrigins bounds the networks one watched prefix may name.
const MaxBGPExpectedOrigins = 32

type BGPVisibilityCounts struct {
	EligiblePeers        int                          `json:"eligible_peers"`
	VisiblePeers         int                          `json:"visible_peers"`
	AmbiguousOriginPeers int                          `json:"ambiguous_origin_peers"`
	Origins              []bgp.PublicVisibilityOrigin `json:"origins"`
}

type BGPVisibilityObservation struct {
	Source            string               `json:"source"`
	Collector         string               `json:"collector"`
	ObservedAt        time.Time            `json:"observed_at"`
	BaselineClock     time.Time            `json:"baseline_clock"`
	ArchiveClock      time.Time            `json:"archive_clock"`
	BaselineSHA256    string               `json:"baseline_sha256"`
	ArchiveSHA256     string               `json:"archive_sha256"`
	PolicyVersion     string               `json:"policy_version"`
	MinimumPeerRoutes int                  `json:"minimum_peer_routes"`
	Availability      string               `json:"availability"`
	Counts            *BGPVisibilityCounts `json:"counts,omitempty"`
	// MoreSpecifics are the smaller routes inside the prefix at this point, and Covering is
	// the larger one around it. They are kept with the monitor, not with its history.
	MoreSpecifics    []bgp.PublicNearbyRoute `json:"-"`
	TooManySpecifics bool                    `json:"-"`
	Covering         *bgp.PublicNearbyRoute  `json:"-"`
}

const bgpVisibilityMonitorColumns = `id::text,prefix::text,minimum_visible_basis_points,alert_on_partial,alert_on_loss,
 expected_origins,alert_on_origin,alert_on_rpki_invalid,alert_on_path,findings,nearby,created_at`

func (BGPVisibility) ListMonitors(ctx context.Context, sc tenancy.Scope) ([]BGPVisibilityMonitor, error) {
	if err := verifyBGPVisibilityScope(ctx, sc); err != nil {
		return nil, err
	}
	rows, err := sc.Q.Query(ctx, `SELECT `+bgpVisibilityMonitorColumns+`
 FROM bgp_visibility_monitors WHERE tenant_id=$1 ORDER BY prefix LIMIT $2`, sc.Tenant.String(), MaxBGPVisibilityMonitors+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	monitors := []BGPVisibilityMonitor{}
	for rows.Next() {
		monitor, err := scanBGPVisibilityMonitor(rows)
		if err != nil {
			return nil, err
		}
		monitors = append(monitors, monitor)
	}
	if len(monitors) > MaxBGPVisibilityMonitors {
		return nil, ErrBGPVisibilityInput
	}
	return monitors, rows.Err()
}

func (BGPVisibility) SaveMonitor(ctx context.Context, sc tenancy.Scope, monitor BGPVisibilityMonitor) (BGPVisibilityMonitor, error) {
	if err := verifyBGPVisibilityScope(ctx, sc); err != nil {
		return BGPVisibilityMonitor{}, err
	}
	if !monitor.Prefix.IsValid() || monitor.Prefix != monitor.Prefix.Masked() || monitor.Prefix.Addr().Is4In6() ||
		monitor.MinimumVisibleBasisPoints < 1 || monitor.MinimumVisibleBasisPoints > 10000 ||
		len(monitor.ExpectedOrigins) > MaxBGPExpectedOrigins || slices.Contains(monitor.ExpectedOrigins, 0) ||
		monitor.AlertOnOrigin && len(monitor.ExpectedOrigins) == 0 {
		return BGPVisibilityMonitor{}, ErrBGPVisibilityInput
	}
	origins := make([]int64, 0, len(monitor.ExpectedOrigins))
	for _, asn := range monitor.ExpectedOrigins {
		origins = append(origins, int64(asn))
	}
	slices.Sort(origins)
	if err := tenancy.AcquireTenantWriteLease(ctx, sc); err != nil {
		return BGPVisibilityMonitor{}, err
	}
	if _, err := sc.Q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('bgp-visibility:'||$1::text,0))`, sc.Tenant.String()); err != nil {
		return BGPVisibilityMonitor{}, err
	}
	var count int
	if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM bgp_visibility_monitors WHERE tenant_id=$1 AND prefix<>$2`,
		sc.Tenant.String(), monitor.Prefix).Scan(&count); err != nil {
		return BGPVisibilityMonitor{}, err
	}
	if count >= MaxBGPVisibilityMonitors {
		return BGPVisibilityMonitor{}, ErrBGPVisibilityInput
	}
	return scanBGPVisibilityMonitor(sc.Q.QueryRow(ctx, `INSERT INTO bgp_visibility_monitors
 (tenant_id,prefix,minimum_visible_basis_points,alert_on_partial,alert_on_loss,expected_origins,alert_on_origin,alert_on_rpki_invalid,alert_on_path)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
 ON CONFLICT (tenant_id,prefix) DO UPDATE SET minimum_visible_basis_points=EXCLUDED.minimum_visible_basis_points,
 alert_on_partial=EXCLUDED.alert_on_partial,alert_on_loss=EXCLUDED.alert_on_loss,expected_origins=EXCLUDED.expected_origins,
 alert_on_origin=EXCLUDED.alert_on_origin,alert_on_rpki_invalid=EXCLUDED.alert_on_rpki_invalid,alert_on_path=EXCLUDED.alert_on_path,
 findings=CASE WHEN (bgp_visibility_monitors.expected_origins,bgp_visibility_monitors.alert_on_origin,bgp_visibility_monitors.alert_on_rpki_invalid)
  IS DISTINCT FROM (EXCLUDED.expected_origins,EXCLUDED.alert_on_origin,EXCLUDED.alert_on_rpki_invalid) THEN NULL ELSE bgp_visibility_monitors.findings END
 RETURNING `+bgpVisibilityMonitorColumns,
		sc.Tenant.String(), monitor.Prefix, monitor.MinimumVisibleBasisPoints, monitor.AlertOnPartial, monitor.AlertOnLoss,
		origins, monitor.AlertOnOrigin, monitor.AlertOnRPKIInvalid, monitor.AlertOnPath))
}

// SetLook records what is wrong with who announces the prefix, and which routes are near it,
// as of the last look.
func (BGPVisibility) SetLook(ctx context.Context, sc tenancy.Scope, id string, findings []BGPOriginFinding, nearby BGPNearbyRoutes) error {
	if err := verifyBGPVisibilityScope(ctx, sc); err != nil {
		return err
	}
	if !bgpVisibilityID(id) {
		return ErrBGPVisibilityInput
	}
	wrong, err := json.Marshal(findings)
	if err != nil {
		return err
	}
	near, err := json.Marshal(nearby)
	if err != nil {
		return err
	}
	_, err = sc.Q.Exec(ctx, `UPDATE bgp_visibility_monitors SET findings=$3::jsonb,nearby=$4::jsonb WHERE tenant_id=$1 AND id=$2`,
		sc.Tenant.String(), id, wrong, near)
	return err
}

// Latest returns the newest observation of every monitor that has one, by monitor.
func (BGPVisibility) Latest(ctx context.Context, sc tenancy.Scope) (map[string]BGPVisibilityObservation, error) {
	if err := verifyBGPVisibilityScope(ctx, sc); err != nil {
		return nil, err
	}
	rows, err := sc.Q.Query(ctx, `SELECT monitor.id::text,`+bgpVisibilityPointColumns+` FROM bgp_visibility_monitors monitor
 CROSS JOIN LATERAL (SELECT * FROM bgp_visibility_points point WHERE point.tenant_id=monitor.tenant_id AND point.monitor_id=monitor.id
  ORDER BY point.observed_at DESC,point.source,point.collector LIMIT 1) latest
 WHERE monitor.tenant_id=$1`, sc.Tenant.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]BGPVisibilityObservation{}
	for rows.Next() {
		var id string
		point, err := scanBGPVisibilityObservation(prefixedRow{rows, &id})
		if err != nil {
			return nil, err
		}
		out[id] = point
	}
	return out, rows.Err()
}

// prefixedRow scans a leading column besides those a scan function knows.
type prefixedRow struct {
	row   pgx.Row
	first any
}

func (r prefixedRow) Scan(into ...any) error { return r.row.Scan(append([]any{r.first}, into...)...) }

func (BGPVisibility) DeleteMonitor(ctx context.Context, sc tenancy.Scope, id string) error {
	if err := verifyBGPVisibilityScope(ctx, sc); err != nil {
		return err
	}
	if !bgpVisibilityID(id) {
		return ErrBGPVisibilityInput
	}
	if err := tenancy.AcquireTenantWriteLease(ctx, sc); err != nil {
		return err
	}
	tag, err := sc.Q.Exec(ctx, `DELETE FROM bgp_visibility_monitors WHERE tenant_id=$1 AND id=$2`, sc.Tenant.String(), id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrBGPVisibilityMissing
	}
	return err
}

func BGPVisibilityMonitorInScope(ctx context.Context, sc tenancy.Scope, id string) (BGPVisibilityMonitor, error) {
	if err := verifyBGPVisibilityScope(ctx, sc); err != nil {
		return BGPVisibilityMonitor{}, err
	}
	if !bgpVisibilityID(id) {
		return BGPVisibilityMonitor{}, ErrBGPVisibilityInput
	}
	return scanBGPVisibilityMonitor(sc.Q.QueryRow(ctx, `SELECT `+bgpVisibilityMonitorColumns+`
 FROM bgp_visibility_monitors WHERE tenant_id=$1 AND id=$2`, sc.Tenant.String(), id))
}

func scanBGPVisibilityMonitor(row pgx.Row) (BGPVisibilityMonitor, error) {
	var out BGPVisibilityMonitor
	var prefix string
	var origins []int64
	var findings, nearby []byte
	err := row.Scan(&out.ID, &prefix, &out.MinimumVisibleBasisPoints, &out.AlertOnPartial, &out.AlertOnLoss,
		&origins, &out.AlertOnOrigin, &out.AlertOnRPKIInvalid, &out.AlertOnPath, &findings, &nearby, &out.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return BGPVisibilityMonitor{}, ErrBGPVisibilityMissing
	}
	if err != nil {
		return BGPVisibilityMonitor{}, err
	}
	out.ExpectedOrigins = make([]uint32, 0, len(origins))
	for _, asn := range origins {
		if asn < 1 || asn > math.MaxUint32 {
			return BGPVisibilityMonitor{}, ErrBGPVisibilityInput
		}
		out.ExpectedOrigins = append(out.ExpectedOrigins, uint32(asn))
	}
	out.Findings = []BGPOriginFinding{}
	if len(findings) > 0 {
		if err := json.Unmarshal(findings, &out.Findings); err != nil {
			return BGPVisibilityMonitor{}, err
		}
	}
	if len(nearby) > 0 {
		if err := json.Unmarshal(nearby, &out.Nearby); err != nil {
			return BGPVisibilityMonitor{}, err
		}
	}
	out.Prefix, err = netip.ParsePrefix(prefix)
	return out, err
}

func verifyBGPVisibilityScope(ctx context.Context, sc tenancy.Scope) error {
	id, ok := tenancy.FromContext(ctx)
	if !ok || id != sc.Tenant || sc.Q == nil {
		return tenancy.ErrNoTenant
	}
	return nil
}

func bgpVisibilityID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil && id.String() == raw
}

func appendBGPVisibilityCounts(observation BGPVisibilityObservation) (eligible, visible, ambiguous *int, origins []byte, err error) {
	counts := observation.Counts
	if observation.Availability != "available" {
		if counts != nil {
			err = ErrBGPVisibilityInput
		}
		return
	}
	if counts == nil || counts.EligiblePeers < 1 || counts.EligiblePeers > 65535 || counts.VisiblePeers < 0 ||
		counts.VisiblePeers > counts.EligiblePeers || counts.AmbiguousOriginPeers < 0 || counts.AmbiguousOriginPeers > counts.VisiblePeers ||
		len(counts.Origins) > 4096 {
		return nil, nil, nil, nil, ErrBGPVisibilityInput
	}
	last := uint32(0)
	for _, origin := range counts.Origins {
		if origin.ASN <= last || origin.Peers < 1 || origin.Peers > counts.VisiblePeers {
			return nil, nil, nil, nil, ErrBGPVisibilityInput
		}
		last = origin.ASN
	}
	originCounts := counts.Origins
	if originCounts == nil {
		originCounts = []bgp.PublicVisibilityOrigin{}
	}
	origins, err = json.Marshal(originCounts)
	return &counts.EligiblePeers, &counts.VisiblePeers, &counts.AmbiguousOriginPeers, origins, err
}
