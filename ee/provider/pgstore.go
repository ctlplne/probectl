// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

// See ee/doc.go for the boundary rules every ee/ file observes.

package provider

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	coreaudit "github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// PGStore is the production Store. Every query runs inside
// tenancy.InProvider — the probectl_provider role — so the provider plane's
// reach is bounded by that role's grants AT THE STORAGE LAYER: lifecycle
// tables, the provider audit chain, and aggregate fleet views. It has no raw
// agents grant and cannot read tests, results, or any telemetry table even
// if this code were buggy (defense-in-depth, guardrail 1).
type PGStore struct {
	pool *pgxpool.Pool
	q    tenancy.Querier // set only on the transaction-bound mutation facade
}

// NewPGStore wraps a pool.
func NewPGStore(pool *pgxpool.Pool) *PGStore { return &PGStore{pool: pool} }

func (s *PGStore) in(ctx context.Context, fn func(context.Context, tenancy.Querier) error) error {
	if s.q != nil {
		return fn(ctx, s.q)
	}
	return tenancy.InProvider(ctx, s.pool, fn)
}

type transactionalAuditSink interface {
	AppendTx(context.Context, tenancy.Querier, string, string, string, map[string]any) error
	AppendBreakGlassTx(
		context.Context,
		tenancy.Querier,
		string,
		string,
		string,
		map[string]any,
		coreaudit.IRAttribution,
	) error
}

type boundProviderAudit struct {
	q    tenancy.Querier
	sink transactionalAuditSink
}

func (a boundProviderAudit) Append(ctx context.Context, actor, action, target string, data map[string]any) error {
	return a.sink.AppendTx(ctx, a.q, actor, action, target, data)
}

func (a boundProviderAudit) AppendBreakGlass(
	ctx context.Context,
	actor, action, target string,
	data map[string]any,
	attribution coreaudit.IRAttribution,
) error {
	return a.sink.AppendBreakGlassTx(
		ctx,
		a.q,
		actor,
		action,
		target,
		data,
		attribution,
	)
}

// WithAuditedMutation runs the provider write and audit-chain append inside the
// same provider-scoped transaction. The callback receives a facade bound to the
// current pgx transaction, so its Store methods cannot commit independently.
func (s *PGStore) WithAuditedMutation(ctx context.Context, sink AuditSink, fn AuditedMutation) error {
	txSink, ok := sink.(transactionalAuditSink)
	if !ok {
		return errors.New("provider: audit sink cannot join provider transaction")
	}
	return s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		return fn(ctx, &PGStore{q: q}, boundProviderAudit{q: q, sink: txSink})
	})
}

func mapPGErr(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // unique_violation
			return ErrConflict
		case "22P02": // invalid_text_representation: a tenant or grant id that is not a UUID
			return validationError("provider: malformed identifier")
		}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// --- operators ---

const operatorCols = `id::text, email, name, role, status, password_hash <> '', created_at`

func scanOperator(row pgx.Row) (Operator, error) {
	var op Operator
	err := row.Scan(&op.ID, &op.Email, &op.Name, &op.Role, &op.Status, &op.Enrolled, &op.CreatedAt)
	return op, err
}

// OperatorEnrollTTL bounds how long an unredeemed operator enrollment token can
// be used (DPR-178). It used to be forever: the token is single-use and hashed
// at rest, but until someone redeemed it, the message carrying it stayed a live
// credential for the product's highest-privilege domain. The agent side of the
// same idea has always been an hour; a person who must install an authenticator
// gets a day.
const OperatorEnrollTTL = 24 * time.Hour

func insertOperator(
	ctx context.Context,
	q tenancy.Querier,
	op Operator,
	enrollTokenHash []byte,
) (Operator, error) {
	return scanOperator(q.QueryRow(ctx,
		`INSERT INTO provider_operators (email, name, role, status, enroll_token_hash, enroll_expires_at)
		 VALUES ($1, $2, $3, 'disabled', $4, now() + $5::interval) RETURNING `+operatorCols,
		op.Email, op.Name, op.Role, enrollTokenHash, OperatorEnrollTTL.String()))
}

func (s *PGStore) CreateOperator(ctx context.Context, op Operator, enrollTokenHash []byte) (Operator, error) {
	var out Operator
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		var e error
		out, e = insertOperator(ctx, q, op, enrollTokenHash)
		return e
	})
	return out, mapPGErr(err)
}

func (s *PGStore) BootstrapOperator(
	ctx context.Context,
	op Operator,
	enrollTokenHash []byte,
) (Operator, error) {
	var out Operator
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		// The provider operator roster is deployment-global, so one transaction
		// lock serializes the empty-roster predicate with the first insert.
		if _, err := q.Exec(ctx,
			`SELECT pg_advisory_xact_lock(hashtextextended('probectl:provider-bootstrap', 0))`); err != nil {
			return err
		}
		var closed bool
		if err := q.QueryRow(ctx, bootstrapClosedSQL).Scan(&closed); err != nil {
			return err
		}
		if closed {
			return ErrConflict
		}
		// Only a first admin whose token ran out can be left here: take their place.
		var err error
		out, err = scanOperator(q.QueryRow(ctx,
			`UPDATE provider_operators
			    SET email=$1, name=$2, role=$3, status='disabled', enroll_token_hash=$4, enroll_expires_at=now()+$5::interval,
			        totp_key_id='', totp_wrapped_dek=NULL, totp_ciphertext=NULL, created_at=now(), updated_at=now()
			  WHERE id=(SELECT id FROM provider_operators WHERE password_hash='' ORDER BY created_at LIMIT 1)
			  RETURNING `+operatorCols,
			op.Email, op.Name, op.Role, enrollTokenHash, OperatorEnrollTTL.String()))
		if errors.Is(err, pgx.ErrNoRows) {
			out, err = insertOperator(ctx, q, op, enrollTokenHash)
		}
		return err
	})
	return out, mapPGErr(err)
}

func (s *PGStore) ReissueOperatorEnrollment(ctx context.Context, id string, enrollTokenHash []byte) (Operator, error) {
	var out Operator
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		var err error
		out, err = scanOperator(q.QueryRow(ctx,
			`UPDATE provider_operators
			    SET status='disabled', enroll_token_hash=$2, enroll_expires_at=now()+$3::interval,
			        totp_key_id='', totp_wrapped_dek=NULL, totp_ciphertext=NULL, updated_at=now()
			  WHERE id=$1 AND password_hash='' RETURNING `+operatorCols,
			id, enrollTokenHash, OperatorEnrollTTL.String()))
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var enrolled bool
		if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM provider_operators WHERE id=$1)`, id).Scan(&enrolled); err != nil {
			return err
		}
		if enrolled {
			return errOperatorEnrolled
		}
		return ErrNotFound
	})
	return out, mapPGErr(err)
}

func (s *PGStore) OperatorByEmail(ctx context.Context, email string) (*Operator, *Credential, error) {
	var op Operator
	var cred Credential
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		var keyID string
		var wrapped, ct []byte
		if err := q.QueryRow(ctx,
			`SELECT id::text, email, name, role, status, password_hash <> '', created_at,
			        password_hash, totp_key_id, totp_wrapped_dek, totp_ciphertext
			   FROM provider_operators WHERE lower(email) = lower($1)`, email).
			Scan(&op.ID, &op.Email, &op.Name, &op.Role, &op.Status, &op.Enrolled, &op.CreatedAt,
				&cred.PasswordHash, &keyID, &wrapped, &ct); err != nil {
			return err
		}
		cred.TOTP = crypto.Sealed{KeyID: keyID, WrappedDEK: wrapped, Ciphertext: ct}
		return nil
	})
	if err != nil {
		return nil, nil, mapPGErr(err)
	}
	return &op, &cred, nil
}

func (s *PGStore) OperatorByEnrollHash(ctx context.Context, hash []byte) (*Operator, error) {
	var op Operator
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		var e error
		// DPR-178: an expired or undated enrollment token is not a token. The
		// window is enforced in the lookup rather than after it, so every caller
		// — enroll start, enroll complete, anything added later — gets the same
		// refusal without having to remember to ask.
		op, e = scanOperator(q.QueryRow(ctx,
			`SELECT `+operatorCols+` FROM provider_operators
			  WHERE enroll_token_hash = $1
			    AND enroll_expires_at IS NOT NULL AND enroll_expires_at > now()`, hash))
		return e
	})
	if err != nil {
		return nil, mapPGErr(err)
	}
	return &op, nil
}

func (s *PGStore) SetOperatorTOTP(ctx context.Context, id string, sealed crypto.Sealed) error {
	return mapPGErr(s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		tag, err := q.Exec(ctx,
			`UPDATE provider_operators SET totp_key_id=$2, totp_wrapped_dek=$3, totp_ciphertext=$4, updated_at=now() WHERE id=$1`,
			id, sealed.KeyID, sealed.WrappedDEK, sealed.Ciphertext)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	}))
}

func (s *PGStore) BindEnrollmentTOTP(ctx context.Context, id string, tokenHash []byte, sealed crypto.Sealed) error {
	return mapPGErr(s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		// The token, expiry and unbound state are checked by this UPDATE. A
		// concurrent second start waits on the row lock, then affects no rows.
		tag, err := q.Exec(ctx,
			`UPDATE provider_operators
			    SET totp_key_id=$3, totp_wrapped_dek=$4, totp_ciphertext=$5, updated_at=now()
			  WHERE id=$1 AND enroll_token_hash=$2
			    AND enroll_expires_at > now() AND status='disabled' AND password_hash=''
			    AND totp_key_id='' AND coalesce(octet_length(totp_wrapped_dek),0)=0
			    AND coalesce(octet_length(totp_ciphertext),0)=0`,
			id, tokenHash, sealed.KeyID, sealed.WrappedDEK, sealed.Ciphertext)
		if err == nil && tag.RowsAffected() != 1 {
			return ErrForbidden
		}
		return err
	}))
}

func (s *PGStore) CompleteEnrollment(ctx context.Context, id string, tokenHash []byte, passwordHash string) error {
	return mapPGErr(s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		// Competing completions may both verify the same TOTP before this
		// mutation. Only the first can consume the still-live token.
		tag, err := q.Exec(ctx,
			`UPDATE provider_operators
			    SET password_hash=$3, status='active', enroll_token_hash=NULL,
			        enroll_expires_at=NULL, updated_at=now()
			  WHERE id=$1 AND enroll_token_hash=$2
			    AND enroll_expires_at > now() AND status='disabled' AND password_hash=''
			    AND totp_key_id<>'' AND coalesce(octet_length(totp_wrapped_dek),0)>0
			    AND coalesce(octet_length(totp_ciphertext),0)>0`,
			id, tokenHash, passwordHash)
		if err == nil && tag.RowsAffected() != 1 {
			return ErrForbidden
		}
		return err
	}))
}

// OperatorTOTP is one operator's id and its envelope-sealed TOTP secret, for
// deployment-envelope rewrap (PLAT-04).
type OperatorTOTP struct {
	ID     string
	Sealed crypto.Sealed
}

// ListOperatorTOTPs returns every operator that has a sealed TOTP secret so a
// deployment-envelope rotation can re-seal them from a retired KEK to the active
// one. An operator mid-enrollment with no TOTP yet (empty key id) is skipped.
func (s *PGStore) ListOperatorTOTPs(ctx context.Context) ([]OperatorTOTP, error) {
	var out []OperatorTOTP
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		rows, err := q.Query(ctx,
			`SELECT id::text, totp_key_id, totp_wrapped_dek, totp_ciphertext
			   FROM provider_operators
			  WHERE coalesce(totp_key_id, '') <> ''
			  ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, keyID string
			var wrapped, ct []byte
			if err := rows.Scan(&id, &keyID, &wrapped, &ct); err != nil {
				return err
			}
			out = append(out, OperatorTOTP{ID: id, Sealed: crypto.Sealed{KeyID: keyID, WrappedDEK: wrapped, Ciphertext: ct}})
		}
		return rows.Err()
	})
	return out, mapPGErr(err)
}

func (s *PGStore) ActivateOperator(ctx context.Context, id, passwordHash string) error {
	return mapPGErr(s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		tag, err := q.Exec(ctx,
			`UPDATE provider_operators SET password_hash=$2, status='active', enroll_token_hash=NULL, updated_at=now() WHERE id=$1`,
			id, passwordHash)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	}))
}

func (s *PGStore) SetOperatorStatus(ctx context.Context, id, status string) error {
	return mapPGErr(s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		tag, err := q.Exec(ctx,
			`UPDATE provider_operators SET status=$2, updated_at=now() WHERE id=$1`, id, status)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	}))
}

func (s *PGStore) ListOperators(ctx context.Context) ([]Operator, error) {
	var out []Operator
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		rows, err := q.Query(ctx, `SELECT `+operatorCols+` FROM provider_operators ORDER BY email`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			op, err := scanOperator(rows)
			if err != nil {
				return err
			}
			out = append(out, op)
		}
		return rows.Err()
	})
	return out, mapPGErr(err)
}

const bootstrapClosedSQL = `SELECT EXISTS (SELECT 1 FROM provider_operators
	WHERE password_hash<>'' OR enroll_expires_at > now())`

func (s *PGStore) BootstrapClosed(ctx context.Context) (bool, error) {
	var closed bool
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		return q.QueryRow(ctx, bootstrapClosedSQL).Scan(&closed)
	})
	return closed, mapPGErr(err)
}

// --- tenants ---

const tenantCols = `id::text, slug, name, status, isolation_model, residency, created_at`
const tenantProvisionCols = `id::text, slug, name, 'provisioning'::text, isolation_model, residency, created_at`

func scanTenant(row pgx.Row) (Tenant, error) {
	var t Tenant
	err := row.Scan(&t.ID, &t.Slug, &t.Name, &t.Status, &t.IsolationModel, &t.Residency, &t.CreatedAt)
	return t, err
}

func lockTenantBand(ctx context.Context, q tenancy.Querier) error {
	_, err := q.Exec(ctx,
		`SELECT pg_advisory_xact_lock(hashtextextended('probectl:tenant-band', 0))`)
	return err
}

func enforceTenantBand(ctx context.Context, q tenancy.Querier, tenantBand int) error {
	if tenantBand <= 0 {
		return nil
	}
	var active int
	if err := q.QueryRow(ctx,
		`SELECT count(*) FROM tenants WHERE status IN ('active','suspended')`).Scan(&active); err != nil {
		return err
	}
	if active >= tenantBand {
		return ErrBandExhausted
	}
	return nil
}

func (s *PGStore) CreateTenant(
	ctx context.Context,
	slug, name, isolationModel, residency string,
	tenantBand int,
) (Tenant, error) {
	if isolationModel == "" {
		isolationModel = "pooled"
	}
	if isolationModel != "pooled" {
		return Tenant{}, errors.New("provider: isolated tenants must use resumable provisioning")
	}
	var out Tenant
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		if err := lockTenantBand(ctx, q); err != nil {
			return err
		}
		if err := enforceTenantBand(ctx, q, tenantBand); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, slug); err != nil {
			return err
		}
		var pending bool
		if err := q.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM tenant_provisioning WHERE slug = $1)`, slug).Scan(&pending); err != nil {
			return err
		}
		if pending {
			return ErrConflict
		}
		var e error
		out, e = scanTenant(q.QueryRow(ctx,
			`INSERT INTO tenants (slug, name, isolation_model, residency) VALUES ($1, $2, $3, $4) RETURNING `+tenantCols,
			slug, name, isolationModel, residency))
		return e
	})
	return out, mapPGErr(err)
}

func (s *PGStore) CreateTenantProvision(
	ctx context.Context,
	slug, name, isolationModel, residency string,
) (Tenant, error) {
	if isolationModel != "siloed" && isolationModel != "hybrid" {
		return Tenant{}, errors.New("provider: resumable provisioning requires siloed or hybrid isolation")
	}
	var out Tenant
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		if _, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, slug); err != nil {
			return err
		}
		var exists bool
		if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenants WHERE slug = $1)`, slug).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrConflict
		}
		var err error
		out, err = scanTenant(q.QueryRow(ctx,
			`INSERT INTO tenant_provisioning (slug, name, isolation_model, residency)
			 VALUES ($1, $2, $3, $4) RETURNING `+tenantProvisionCols,
			slug, name, isolationModel, residency))
		return err
	})
	return out, mapPGErr(err)
}

func (s *PGStore) CompleteTenantProvision(
	ctx context.Context,
	id string,
	tenantBand int,
) (Tenant, bool, error) {
	var out Tenant
	completed := false
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		if err := lockTenantBand(ctx, q); err != nil {
			return err
		}
		pending, err := scanTenant(q.QueryRow(ctx,
			`SELECT `+tenantProvisionCols+` FROM tenant_provisioning WHERE id = $1`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			out, err = scanTenant(q.QueryRow(ctx, `SELECT `+tenantCols+` FROM tenants WHERE id = $1`, id))
			if err == nil && out.Status != "active" {
				return ErrConflict
			}
			return err
		}
		if err != nil {
			return err
		}
		if err := enforceTenantBand(ctx, q, tenantBand); err != nil {
			return err
		}
		if _, err := q.Exec(ctx,
			`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, pending.Slug); err != nil {
			return err
		}
		out, err = scanTenant(q.QueryRow(ctx,
			`INSERT INTO tenants (id, slug, name, status, isolation_model, residency, created_at, updated_at)
			 VALUES ($1, $2, $3, 'active', $4, $5, $6, now())
			 RETURNING `+tenantCols,
			pending.ID, pending.Slug, pending.Name, pending.IsolationModel, pending.Residency, pending.CreatedAt))
		if err != nil {
			return err
		}
		if tag, err := q.Exec(ctx, `DELETE FROM tenant_provisioning WHERE id = $1`, id); err != nil {
			return err
		} else if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		completed = true
		return nil
	})
	if err != nil {
		return Tenant{}, false, mapPGErr(err)
	}
	return out, completed, nil
}

// RecordProvisionAttempt writes the step ledger for a stranded attempt.
func (s *PGStore) RecordProvisionAttempt(ctx context.Context, id, step, failure string) error {
	return s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		_, err := q.Exec(ctx,
			`UPDATE tenant_provisioning
			    SET last_step = $2, last_error = $3, last_attempt_at = now()
			  WHERE id = $1::uuid`, id, step, failure)
		return err
	})
}

// AbandonProvision deletes a staging row. It reports whether a row was
// removed so the caller can tell "abandoned" from "already gone".
func (s *PGStore) AbandonProvision(ctx context.Context, id string) (bool, error) {
	var removed bool
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		tag, err := q.Exec(ctx, `DELETE FROM tenant_provisioning WHERE id = $1::uuid`, id)
		if err != nil {
			return err
		}
		removed = tag.RowsAffected() == 1
		return nil
	})
	return removed, mapPGErr(err)
}

// ListQuarantined reads tenant_quarantine (migration 0130) joined to the
// registry, newest quarantine first. Provider-domain metadata only: the cause
// and fix of a failed isolation proof, never tenant telemetry.
func (s *PGStore) ListQuarantined(ctx context.Context, staleAfter time.Duration) ([]QuarantinedTenant, error) {
	var out []QuarantinedTenant
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		rows, err := q.Query(ctx,
			`SELECT q.tenant::text, t.slug, t.name, t.isolation_model, q.plane, q.reason,
			        q.detail, q.remedy, q.replica, q.since, q.checked_at,
			        q.checked_at < now() - make_interval(secs => $1)
			   FROM tenant_quarantine q
			   JOIN tenants t ON t.id = q.tenant
			  ORDER BY q.since DESC, q.tenant, q.replica`, staleAfter.Seconds())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e QuarantinedTenant
			if err := rows.Scan(&e.TenantID, &e.Slug, &e.Name, &e.IsolationModel, &e.Plane, &e.Reason,
				&e.Detail, &e.Remedy, &e.Replica, &e.Since, &e.CheckedAt, &e.Stale); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, mapPGErr(err)
}

// ListStrandedProvisions returns attempts whose LAST attempt is older than
// age, newest first. age <= 0 lists every in-flight attempt.
func (s *PGStore) ListStrandedProvisions(ctx context.Context, age time.Duration) ([]StrandedProvision, error) {
	var out []StrandedProvision
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		cutoff := time.Now().Add(-age)
		if age <= 0 {
			cutoff = time.Now()
		}
		rows, err := q.Query(ctx,
			`SELECT id::text, slug, name, isolation_model, residency,
			        created_at, last_attempt_at, last_step, last_error
			   FROM tenant_provisioning
			  WHERE last_attempt_at <= $1
			  ORDER BY last_attempt_at DESC`, cutoff)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p StrandedProvision
			if err := rows.Scan(&p.ID, &p.Slug, &p.Name, &p.IsolationModel, &p.Residency,
				&p.CreatedAt, &p.LastAttemptAt, &p.LastStep, &p.LastError); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, mapPGErr(err)
}

func (s *PGStore) RenameTenant(ctx context.Context, id, name string) (Tenant, error) {
	var out Tenant
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		var e error
		out, e = scanTenant(q.QueryRow(ctx,
			`UPDATE tenants SET name=$2, updated_at=now() WHERE id=$1 RETURNING `+tenantCols, id, name))
		return e
	})
	return out, mapPGErr(err)
}

func (s *PGStore) SetTenantStatus(ctx context.Context, id string, from []string, status string) (Tenant, error) {
	var out Tenant
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		var e error
		out, e = scanTenant(q.QueryRow(ctx,
			`UPDATE tenants SET status=$2, updated_at=now() WHERE id=$1 AND status = ANY($3) RETURNING `+tenantCols, id, status, from))
		if !errors.Is(e, pgx.ErrNoRows) {
			return e
		}
		// Not moved: either no such tenant, or its current state forbids it.
		var current string
		if err := q.QueryRow(ctx, `SELECT status FROM tenants WHERE id=$1`, id).Scan(&current); err != nil {
			return err
		}
		return tenantTransitionConflict(current, status)
	})
	return out, mapPGErr(err)
}

func (s *PGStore) ListTenants(ctx context.Context) ([]Tenant, error) {
	var out []Tenant
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		rows, err := q.Query(ctx, `
			SELECT id::text, slug, name, status, isolation_model, residency, created_at
			  FROM tenants
			UNION ALL
			SELECT id::text, slug, name, 'provisioning', isolation_model, residency, created_at
			  FROM tenant_provisioning
			 ORDER BY slug`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scanTenant(rows)
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, mapPGErr(err)
}

func (s *PGStore) TenantBySlug(ctx context.Context, slug string) (*Tenant, error) {
	var out Tenant
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		var err error
		out, err = scanTenant(q.QueryRow(ctx, `SELECT `+tenantCols+` FROM tenants WHERE slug = $1`, slug))
		if errors.Is(err, pgx.ErrNoRows) {
			out, err = scanTenant(q.QueryRow(ctx,
				`SELECT `+tenantProvisionCols+` FROM tenant_provisioning WHERE slug = $1`, slug))
		}
		return err
	})
	if err != nil {
		return nil, mapPGErr(err)
	}
	return &out, nil
}

func (s *PGStore) CountActiveTenants(ctx context.Context) (int, error) {
	var n int
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		// Suspended tenants still occupy a licensed band slot; offboarded do not.
		return q.QueryRow(ctx,
			`SELECT count(*) FROM tenants WHERE status IN ('active','suspended')`).Scan(&n)
	})
	return n, mapPGErr(err)
}

// --- fleet (the sanctioned cross-tenant read: counts/versions only) ---

func (s *PGStore) FleetSummary(ctx context.Context) ([]TenantFleet, error) {
	var out []TenantFleet
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		// Reads the AGGREGATE-ONLY fleet view (migration 0088), not agents:
		// the provider role holds no row-read capability on tenant-owned agent
		// rows, so this query cannot be widened into one (S-1612260f).
		rows, err := q.Query(ctx, `
			SELECT t.id::text, t.slug, t.name, t.status,
			       coalesce(c.agents_total, 0),
			       coalesce(c.agents_online, 0),
			       coalesce(c.agents_stale, 0)
			  FROM tenants t
			  LEFT JOIN provider_agent_fleet_counts c ON c.tenant_id = t.id
			 ORDER BY t.slug`)
		if err != nil {
			return err
		}
		idx := map[string]int{}
		for rows.Next() {
			var f TenantFleet
			if err := rows.Scan(&f.TenantID, &f.TenantSlug, &f.TenantName, &f.TenantStatus,
				&f.AgentsTotal, &f.AgentsOnline, &f.AgentsStale); err != nil {
				rows.Close()
				return err
			}
			f.Versions = map[string]int{}
			idx[f.TenantID] = len(out)
			out = append(out, f)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		vrows, err := q.Query(ctx, `
			SELECT tenant_id::text, agent_version, agents
			  FROM provider_agent_fleet_versions`)
		if err != nil {
			return err
		}
		defer vrows.Close()
		for vrows.Next() {
			var tid, ver string
			var n int
			if err := vrows.Scan(&tid, &ver, &n); err != nil {
				return err
			}
			if i, ok := idx[tid]; ok {
				out[i].Versions[ver] = n
			}
		}
		return vrows.Err()
	})
	return out, mapPGErr(err)
}

// --- break-glass grants ---

const grantCols = `g.id::text, g.operator_id::text, o.email, g.tenant_id::text, g.reason, g.scope,
	g.granted_by, g.granted_at, g.expires_at,
	coalesce(g.consented_by,''), g.consented_at, coalesce(g.denied_by,''), g.denied_at,
	coalesce(g.revoked_by,''), g.revoked_at, g.use_count,
	g.tenant_revoke_audit_pending, g.tenant_revoke_audit_attempted_at,
	g.tenant_revoke_audit_delivered_at`

func scanGrant(row pgx.Row) (Grant, error) {
	var g Grant
	err := row.Scan(&g.ID, &g.OperatorID, &g.OperatorEmail, &g.TenantID, &g.Reason, &g.Scope,
		&g.GrantedBy, &g.GrantedAt, &g.ExpiresAt,
		&g.ConsentedBy, &g.ConsentedAt, &g.DeniedBy, &g.DeniedAt,
		&g.RevokedBy, &g.RevokedAt, &g.UseCount,
		&g.tenantRevokeAuditPending, &g.tenantRevokeAuditAttemptedAt,
		&g.tenantRevokeAuditDeliveredAt)
	return g, err
}

const grantFrom = ` FROM break_glass_grants g JOIN provider_operators o ON o.id = g.operator_id `

func (s *PGStore) CreateGrant(ctx context.Context, g Grant) (Grant, error) {
	var out Grant
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		var id string
		if err := q.QueryRow(ctx,
			`INSERT INTO break_glass_grants (operator_id, tenant_id, reason, scope, granted_by, granted_at, expires_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id::text`,
			g.OperatorID, g.TenantID, g.Reason, g.Scope, g.GrantedBy, g.GrantedAt, g.ExpiresAt).Scan(&id); err != nil {
			return err
		}
		var e error
		out, e = scanGrant(q.QueryRow(ctx, `SELECT `+grantCols+grantFrom+`WHERE g.id = $1`, id))
		return e
	})
	return out, mapPGErr(err)
}

func (s *PGStore) GetGrant(ctx context.Context, id string) (*Grant, error) {
	var g Grant
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		var e error
		g, e = scanGrant(q.QueryRow(ctx, `SELECT `+grantCols+grantFrom+`WHERE g.id = $1`, id))
		return e
	})
	if err != nil {
		return nil, mapPGErr(err)
	}
	return &g, nil
}

func (s *PGStore) listGrants(ctx context.Context, where string, args ...any) ([]Grant, error) {
	var out []Grant
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		rows, err := q.Query(ctx, `SELECT `+grantCols+grantFrom+where+` ORDER BY g.granted_at DESC`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			g, err := scanGrant(rows)
			if err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, mapPGErr(err)
}

func (s *PGStore) ListGrants(ctx context.Context) ([]Grant, error) {
	return s.listGrants(ctx, "")
}

func (s *PGStore) ListGrantsForTenant(ctx context.Context, tenantID string) ([]Grant, error) {
	return s.listGrants(ctx, `WHERE g.tenant_id = $1`, tenantID)
}

// decideGrant is the ONE state-transition primitive for break-glass consent,
// deny and revoke (Foundation-Loop S-ae06d833). Every transition now does what
// UseGrant always did: take the row lock, re-read the state INSIDE the
// transaction, and re-state the precondition as UPDATE predicates so a lost
// race fails closed at the storage layer instead of relying on the ordering of
// cases in a Go switch. setSQL assigns the decision columns; guardSQL is the
// extra precondition that transition requires beyond "still pending".
func (s *PGStore) decideGrant(ctx context.Context, id, setSQL, guardSQL string, by string, at time.Time) (*Grant, error) {
	var g Grant
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		var err error
		g, err = scanGrant(q.QueryRow(ctx,
			`SELECT `+grantCols+grantFrom+`WHERE g.id = $1 FOR UPDATE OF g`, id))
		if err != nil {
			return err
		}
		tag, err := q.Exec(ctx,
			`UPDATE break_glass_grants SET `+setSQL+` WHERE id = $1 `+guardSQL, id, by, at)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			// Another transaction decided this grant first. Fail closed: the
			// caller sees the conflict rather than a silently clobbered state.
			return ErrGrantDecided
		}
		g, err = scanGrant(q.QueryRow(ctx, `SELECT `+grantCols+grantFrom+`WHERE g.id = $1`, id))
		return err
	})
	if err != nil {
		return nil, mapPGErr(err)
	}
	return &g, nil
}

// pendingGuard is the "still undecided" precondition shared by consent and
// deny: no prior decision of any kind, and not yet expired.
const pendingGuard = `AND consented_at IS NULL AND denied_at IS NULL AND revoked_at IS NULL AND expires_at > $3`

func (s *PGStore) ConsentGrant(ctx context.Context, id, by string, at time.Time) (*Grant, error) {
	// An EXPIRED grant for the same operator and tenant still matches the
	// single-live-grant index (a partial index cannot see now()); retire it so
	// this consent can take the slot (migration 0123). A grant that is still
	// usable is never touched, so a second live grant stays impossible.
	if err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		_, err := q.Exec(ctx,
			`UPDATE break_glass_grants o
			    SET superseded_at = $2
			   FROM break_glass_grants g
			  WHERE g.id = $1
			    AND o.operator_id = g.operator_id AND o.tenant_id = g.tenant_id AND o.id <> g.id
			    AND o.consented_at IS NOT NULL AND o.denied_at IS NULL AND o.revoked_at IS NULL
			    AND o.superseded_at IS NULL AND o.expires_at <= $2`, id, at)
		return err
	}); err != nil {
		return nil, mapPGErr(err)
	}
	return s.decideGrant(ctx, id, `consented_by=$2, consented_at=$3`, pendingGuard, by, at)
}

func (s *PGStore) DenyGrant(ctx context.Context, id, by string, at time.Time) (*Grant, error) {
	return s.decideGrant(ctx, id, `denied_by=$2, denied_at=$3`, pendingGuard, by, at)
}

// RevokeGrant may follow a consent (revoking an active grant is the point) but
// never a deny or a second revoke, and never resurrects an expired grant.
func (s *PGStore) RevokeGrant(ctx context.Context, id, by string, at time.Time) (*Grant, error) {
	return s.decideGrant(ctx, id, `revoked_by=$2, revoked_at=$3`,
		`AND denied_at IS NULL AND revoked_at IS NULL AND expires_at > $3`, by, at)
}

// RevokeGrantForTenant marks tenant-chain delivery pending in the same provider
// transaction as the access cutoff and provider audit event.
func (s *PGStore) RevokeGrantForTenant(ctx context.Context, id, by string, at time.Time) (*Grant, error) {
	return s.decideGrant(ctx, id,
		`revoked_by=$2, revoked_at=$3, tenant_revoke_audit_pending=true`,
		`AND denied_at IS NULL AND revoked_at IS NULL AND expires_at > $3`, by, at)
}

func (s *PGStore) ListPendingTenantRevokeAudits(ctx context.Context, limit int) ([]Grant, error) {
	if limit < 1 || limit > 1000 {
		return nil, fmt.Errorf("provider: tenant revoke audit batch limit out of range")
	}
	var out []Grant
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		rows, err := q.Query(ctx,
			`SELECT `+grantCols+grantFrom+
				`WHERE g.tenant_revoke_audit_pending
				 ORDER BY g.tenant_revoke_audit_attempted_at NULLS FIRST, g.revoked_at, g.id
				 LIMIT $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			g, err := scanGrant(rows)
			if err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, mapPGErr(err)
}

func (s *PGStore) MarkTenantRevokeAuditAttempted(ctx context.Context, id string) error {
	return mapPGErr(s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		tag, err := q.Exec(ctx,
			`UPDATE break_glass_grants
			    SET tenant_revoke_audit_attempted_at=now()
			  WHERE id=$1 AND tenant_revoke_audit_pending`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrGrantDecided
		}
		return nil
	}))
}

func (s *PGStore) MarkTenantRevokeAuditDelivered(ctx context.Context, id string) error {
	return mapPGErr(s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		tag, err := q.Exec(ctx,
			`UPDATE break_glass_grants
			    SET tenant_revoke_audit_pending=false, tenant_revoke_audit_delivered_at=now()
			  WHERE id=$1 AND tenant_revoke_audit_pending`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			return nil
		}
		var delivered *time.Time
		if err := q.QueryRow(ctx,
			`SELECT tenant_revoke_audit_delivered_at FROM break_glass_grants WHERE id=$1`, id).Scan(&delivered); err != nil {
			return err
		}
		if delivered == nil {
			return ErrGrantDecided
		}
		return nil
	}))
}

// UseGrant is the grant access linearization point. The row lock keeps revoke
// and use mutually ordered, while the repeated UPDATE predicates make the
// fail-closed contract explicit at the storage layer.
func (s *PGStore) UseGrant(ctx context.Context, id, operatorID string, at time.Time) (*Grant, error) {
	var g Grant
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		var err error
		g, err = scanGrant(q.QueryRow(ctx,
			`SELECT `+grantCols+grantFrom+`WHERE g.id = $1 FOR UPDATE OF g`, id))
		if err != nil {
			return err
		}
		if g.OperatorID != operatorID {
			return ErrNotGrantee
		}
		if !g.Usable(at) {
			return fmt.Errorf("%w (state: %s)", ErrNotConsented, g.State(at))
		}
		tag, err := q.Exec(ctx,
			`UPDATE break_glass_grants
			    SET use_count = use_count + 1
			  WHERE id = $1
			    AND operator_id = $2
			    AND consented_at IS NOT NULL
			    AND denied_at IS NULL
			    AND revoked_at IS NULL
			    AND expires_at > $3`,
			id, operatorID, at)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotConsented
		}
		g.UseCount++
		return nil
	})
	if err != nil {
		return nil, mapPGErr(err)
	}
	return &g, nil
}

// --- operator sessions (DPR-033) ---

// PutSession records a freshly issued session by its keyed token hash.
// GAP-03 (docs/guardrails.md G7-1): provider_sessions is provider-DOMAIN state,
// so every session query runs under tenancy.InProvider (probectl_provider) like
// the rest of this store — NOT on the raw pool. Migration 0112 revokes the
// tenant app role from the table and grants the provider role the DML these
// methods issue, so the session path no longer rides probectl_app's grant.
func (s *PGStore) PutSession(ctx context.Context, tokenHash, operatorID string, expires, lastActivity time.Time) error {
	return s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		_, err := q.Exec(ctx,
			`INSERT INTO provider_sessions (token_hash, operator_id, expires_at, last_activity_at)
			 VALUES ($1, $2, $3, $4)
			 ON CONFLICT (token_hash) DO UPDATE SET expires_at = EXCLUDED.expires_at, last_activity_at = EXCLUDED.last_activity_at`,
			tokenHash, operatorID, expires, lastActivity)
		return err
	})
}

// GetSession returns the session's operator AS STORED NOW (status included),
// so a disabled operator's session is refused on every replica at once.
func (s *PGStore) GetSession(ctx context.Context, tokenHash string) (Operator, time.Time, time.Time, bool, error) {
	var (
		op            Operator
		expires, last time.Time
		found         bool
	)
	err := s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		e := q.QueryRow(ctx,
			`SELECT s.expires_at, s.last_activity_at, o.id::text, o.email, o.name, o.role, o.status, o.password_hash <> '', o.created_at
			 FROM provider_sessions s JOIN provider_operators o ON o.id = s.operator_id
			 WHERE s.token_hash = $1`, tokenHash).
			Scan(&expires, &last, &op.ID, &op.Email, &op.Name, &op.Role, &op.Status, &op.Enrolled, &op.CreatedAt)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil // no live session: found stays false, not an error
		}
		if e != nil {
			return e
		}
		found = true
		return nil
	})
	if err != nil {
		return Operator{}, time.Time{}, time.Time{}, false, err
	}
	if !found {
		return Operator{}, time.Time{}, time.Time{}, false, nil
	}
	return op, expires, last, true, nil
}

func (s *PGStore) TouchSession(ctx context.Context, tokenHash string, lastActivity time.Time) error {
	return s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		_, err := q.Exec(ctx, `UPDATE provider_sessions SET last_activity_at = $2 WHERE token_hash = $1`, tokenHash, lastActivity)
		return err
	})
}

func (s *PGStore) DeleteSession(ctx context.Context, tokenHash string) error {
	return s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		_, err := q.Exec(ctx, `DELETE FROM provider_sessions WHERE token_hash = $1`, tokenHash)
		return err
	})
}

func (s *PGStore) DeleteOperatorSessions(ctx context.Context, operatorID string) error {
	return s.in(ctx, func(ctx context.Context, q tenancy.Querier) error {
		_, err := q.Exec(ctx, `DELETE FROM provider_sessions WHERE operator_id = $1`, operatorID)
		return err
	})
}
