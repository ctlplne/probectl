// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package govern

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// PolicyEdit is a requested change to a tenant's policy. A field left out stays
// as it is, a field sent replaces that field, and an empty object clears it.
type PolicyEdit struct {
	Classifications map[string]string `json:"classifications"`
	RedactFrom      *string           `json:"redact_from"`
	RedactExport    *bool             `json:"redact_export"`
	AIRemoteEgress  *bool             `json:"ai_remote_egress"`
	// Strategies sets how each class is masked (FX-48, F34): partial, hash (a
	// keyed pseudonym) or drop.
	Strategies map[string]string `json:"strategies"`
}

// Apply returns prior with the edit made. Reading a policy lists every
// category, so a category sent at its built-in class is not an override:
// sending back what was read changes nothing.
func (e PolicyEdit) Apply(prior Policy) (Policy, error) {
	next := prior
	if e.Classifications != nil {
		next.Overrides = nil
		for name, value := range e.Classifications {
			category, class := Category(name), ParseClass(value)
			builtin, known := defaultClass[category]
			if !known {
				return Policy{}, fmt.Errorf("unknown category %q", name)
			}
			if class == ClassUnset {
				return Policy{}, fmt.Errorf("invalid class for category %s", name)
			}
			if class == builtin {
				continue
			}
			if next.Overrides == nil {
				next.Overrides = map[Category]Class{}
			}
			next.Overrides[category] = class
		}
	}
	if e.RedactFrom != nil {
		next.RedactFrom = ParseClass(*e.RedactFrom)
		if *e.RedactFrom != "" && next.RedactFrom == ClassUnset {
			return Policy{}, errors.New("redact_from must be one of: public, internal, confidential, pii, restricted")
		}
	}
	if e.RedactExport != nil {
		next.RedactExport = *e.RedactExport
	}
	if e.AIRemoteEgress != nil {
		next.AIRemoteEgress = *e.AIRemoteEgress
	}
	if e.Strategies != nil {
		strategies, err := ParseStrategies(e.Strategies)
		if err != nil {
			return Policy{}, err
		}
		next.Strategies = strategies
	}
	return next, nil
}

// PolicyChange is what one edit did.
type PolicyChange struct {
	Prior      Policy
	PriorFound bool
	Next       Policy
}

// ChangePolicyTx applies change to the tenant's current policy, read under the
// same row lock as the write, so an edit never puts back what someone else just
// changed. q must already be allowed to write the row.
func ChangePolicyTx(ctx context.Context, q tenancy.Querier, tenantID, by string, change func(Policy) (Policy, error)) (PolicyChange, error) {
	// A first edit must also serialize with another first edit. A provisional
	// default row is invisible until commit.
	result, err := q.Exec(ctx, `INSERT INTO tenant_governance (tenant_id) VALUES ($1) ON CONFLICT (tenant_id) DO NOTHING`, tenantID)
	if err != nil {
		return PolicyChange{}, err
	}
	done := PolicyChange{PriorFound: result.RowsAffected() == 0}
	if done.PriorFound {
		var exists bool
		done.Prior, exists, err = ScanPolicy(q.QueryRow(ctx, `SELECT `+PolicyColumns+` FROM tenant_governance WHERE tenant_id = $1 FOR UPDATE`, tenantID))
		if err != nil {
			return PolicyChange{}, err
		}
		if !exists {
			return PolicyChange{}, pgx.ErrNoRows
		}
	}
	if done.Next, err = change(done.Prior); err != nil {
		return PolicyChange{}, err
	}
	return done, UpsertPolicyTx(ctx, q, tenantID, done.Next, by)
}
