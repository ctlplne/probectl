// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
)

// SetAdvertiseAddress records the address an agent reported for other agents
// to probe it in agent-to-agent tests (migration 0292); an empty address
// clears it. When the address changed and an enabled agent test names the
// agent, the tenant's test-set version moves in the same transaction, so the
// agents that probe it pull a bundle carrying the new address.
func (Agents) SetAdvertiseAddress(ctx context.Context, s tenancy.Scope, agentID, addr string) error {
	if addr != "" && !testspec.ValidAdvertiseAddress(addr) {
		return apierror.BadRequest("advertise_address must be an IP address or a hostname")
	}
	var changed bool
	err := s.Q.QueryRow(ctx, `UPDATE agents SET advertise_address = NULLIF($3, '')
		 WHERE tenant_id = $1 AND id = $2 AND advertise_address IS DISTINCT FROM NULLIF($3, '') RETURNING true`,
		s.Tenant.String(), agentID, addr).Scan(&changed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // unchanged
	}
	if err != nil {
		return err
	}
	var named bool
	if err := s.Q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tests
		 WHERE tenant_id = $1 AND type = $2 AND enabled AND (target = $3
		   OR $3 = ANY(string_to_array(COALESCE(params->>$4, ''), ','))))`,
		s.Tenant.String(), testspec.AgentType, agentID, testspec.SourceAgentsParam).Scan(&named); err != nil {
		return err
	}
	if !named {
		return nil
	}
	return (TestSets{}).bump(ctx, s)
}

// AdvertisedAddresses returns the reported address of each of ids that has
// one. It reads under the caller's tenant scope (RLS plus the tenant_id
// predicate), so the id of another tenant's agent is simply absent, as is an
// id not in canonical form.
func (Agents) AdvertisedAddresses(ctx context.Context, s tenancy.Scope, ids []string) (map[string]string, error) {
	valid := make([]string, 0, len(ids))
	for _, id := range ids {
		if parsed, err := uuid.Parse(id); err == nil && parsed.String() == id {
			valid = append(valid, id)
		}
	}
	out := map[string]string{}
	if len(valid) == 0 {
		return out, nil
	}
	rows, err := s.Q.Query(ctx, `SELECT id::text, advertise_address FROM agents
		 WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND advertise_address IS NOT NULL`, s.Tenant.String(), valid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, addr string
		if err := rows.Scan(&id, &addr); err != nil {
			return nil, err
		}
		out[id] = addr
	}
	return out, rows.Err()
}
