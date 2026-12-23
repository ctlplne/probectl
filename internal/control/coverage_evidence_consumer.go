// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

var coverageEvidenceRetryTotal atomic.Uint64

// CoverageEvidenceRetryTotal counts durable projection writes or binding
// lookups left pending for broker redelivery after an infrastructure failure.
func CoverageEvidenceRetryTotal() uint64 { return coverageEvidenceRetryTotal.Load() }

// CoverageEvidenceConsumer has its own durable group. ResultFan deliberately
// acknowledges failed cache sinks; coverage writes instead keep the broker
// record pending until the tenant-RLS transaction commits.
type CoverageEvidenceConsumer struct {
	bus       bus.Bus
	pool      *pgxpool.Pool
	binding   pipeline.TenantBinding
	log       *slog.Logger
	nsTenants map[string]string
}

func NewCoverageEvidenceConsumer(b bus.Bus, pool *pgxpool.Pool, binding pipeline.TenantBinding,
	log *slog.Logger) *CoverageEvidenceConsumer {
	if log == nil {
		log = slog.Default()
	}
	return &CoverageEvidenceConsumer{bus: b, pool: pool, binding: binding, log: log}
}

func (c *CoverageEvidenceConsumer) WithNamespaceTenants(ns map[string]string) *CoverageEvidenceConsumer {
	c.nsTenants = ns
	return c
}

func (c *CoverageEvidenceConsumer) LaneFanoutEnabled() bool { return true }

func (c *CoverageEvidenceConsumer) Run(ctx context.Context) error {
	if c.pool == nil || c.binding == nil {
		return errors.New("coverage evidence requires database and tenant binding")
	}
	return pipeline.RunLanes(ctx, c.bus, bus.NetworkResultsTopic, "coverage-evidence", c.nsTenants, c.handleLane)
}

func (c *CoverageEvidenceConsumer) handleLane(ctx context.Context, msg bus.Message, laneTenant string) error {
	var result resultv1.Result
	if err := proto.Unmarshal(msg.Value, &result); err != nil {
		c.log.Warn("coverage evidence: malformed result rejected", "error", err)
		return nil
	}
	// Only exact test-id evidence can support the durable coverage claim. A
	// legacy or non-test result remains available to its other consumers.
	if result.GetAttributes()[otel.AttrTestID] == "" {
		return nil
	}
	if !bindResultTenant(&result, msg, laneTenant) {
		pipeline.RecordTenantRejection()
		logUnboundResult(c.log, "coverage-evidence", &result, msg)
		return nil
	}
	// Network results on the pooled lane are published by the mTLS-authenticated
	// control plane, which stamps the bus key. Strict lanes apply to direct
	// agent-published collector topics, not this control-published topic. The
	// registry check here is an additional boundary over the result pipeline.
	tenant, _, err := pipeline.VerifyBatchTenant(ctx, c.binding, laneTenant,
		[]pipeline.Identity{{Tenant: result.GetTenantId(), Agent: result.GetAgentId(), Version: result.GetAgentVersion()}})
	if errors.Is(err, pipeline.ErrBindingUnavailable) {
		return c.retry(ctx, err, result.GetTenantId())
	}
	if err != nil {
		pipeline.RecordTenantRejection()
		c.log.Warn("coverage evidence: unbound result rejected", "error", err)
		return nil
	}
	observedAt, timed := coverageResultEventTime(&result, time.Now().UTC())
	if !timed {
		c.log.Warn("coverage evidence: result without an agent event time cannot prove freshness",
			"tenant_id", tenant)
		return nil
	}
	observation := store.CoverageObservation{
		TestID: result.GetAttributes()[otel.AttrTestID], AgentID: result.GetAgentId(),
		ProbeFamily: result.GetCanaryType(), Target: result.GetServerAddress(),
		ResultID: result.GetResultId(), IntervalSeconds: result.GetAttributes()[otel.AttrTestInterval],
		ObservedAt: observedAt,
	}
	var accepted bool
	err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), c.pool,
		func(ctx context.Context, scope tenancy.Scope) error {
			var err error
			accepted, err = (store.CoverageEvidenceRecords{}).Record(ctx, scope, observation)
			return err
		})
	if errors.Is(err, store.ErrInvalidCoverageObservation) {
		c.log.Warn("coverage evidence: malformed exact-test observation rejected", "tenant_id", tenant)
		return nil
	}
	if err != nil {
		return c.retry(ctx, err, tenant)
	}
	if !accepted {
		pipeline.RecordTenantRejection()
		c.log.Warn("coverage evidence: test or agent is not owned by the bound tenant", "tenant_id", tenant)
	}
	return nil
}

func coverageResultEventTime(result *resultv1.Result, receivedAt time.Time) (time.Time, bool) {
	if result == nil || result.GetStartTimeUnixNano() <= 0 {
		return time.Time{}, false
	}
	at := pipeline.ResultEventTime(result, receivedAt)
	if at.After(receivedAt) {
		return receivedAt, true
	}
	return at, true
}

func (c *CoverageEvidenceConsumer) retry(ctx context.Context, err error, tenant string) error {
	if ctx.Err() != nil {
		return bus.RetryableDelivery(err) // the consumer is stopping, and nothing is wrong with the store
	}
	coverageEvidenceRetryTotal.Add(1)
	c.log.Error("coverage evidence: durable write unavailable; broker record pending",
		"tenant_id", tenant, "error", err)
	return bus.RetryableDelivery(err)
}
