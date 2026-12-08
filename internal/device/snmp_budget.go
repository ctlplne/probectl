// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"context"
	"errors"
	"fmt"

	"github.com/gosnmp/gosnmp"
)

// These are cumulative across every system, interface, address, sensor, and
// vendor column in a poll. A responsive peer otherwise resets gosnmp's
// per-request timeout forever by returning fresh OIDs (docs/guardrails.md G7-12).
const (
	snmpMaxPollRows   = 32_768
	snmpMaxPollBytes  = 32 << 20
	snmpMaxValueBytes = 64 << 10
)

var errSNMPPollBudget = errors.New("SNMP poll response budget exceeded")

type snmpPollBudgetConn struct {
	snmpConn
	ctx   context.Context
	rows  int
	bytes int
	err   error
}

func newSNMPPollBudgetConn(ctx context.Context, conn snmpConn) *snmpPollBudgetConn {
	return &snmpPollBudgetConn{snmpConn: conn, ctx: ctx}
}

func (b *snmpPollBudgetConn) Get(oids []string) ([]gosnmp.SnmpPDU, error) {
	if err := b.ready(); err != nil {
		return nil, err
	}
	rows, err := b.snmpConn.Get(oids)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if err := b.consume(row); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

func (b *snmpPollBudgetConn) BulkWalk(root string, visit gosnmp.WalkFunc) error {
	if err := b.ready(); err != nil {
		return err
	}
	return b.snmpConn.BulkWalk(root, b.boundedVisit(visit))
}

// The complete IP-MIB address path uses an optional typed walker rather than
// BulkWalk. Keep that capability while applying the same cumulative budget.
func (b *snmpPollBudgetConn) walkInterfaceAddresses(ctx context.Context, visit gosnmp.WalkFunc) error {
	walker, ok := b.snmpConn.(snmpInterfaceAddressWalker)
	if !ok {
		return errors.ErrUnsupported
	}
	if err := b.ready(); err != nil {
		return err
	}
	return walker.walkInterfaceAddresses(ctx, b.boundedVisit(visit))
}

func (b *snmpPollBudgetConn) walkInterfaceAddressTypes(ctx context.Context, visit gosnmp.WalkFunc) error {
	walker, ok := b.snmpConn.(snmpInterfaceAddressWalker)
	if !ok {
		return errors.ErrUnsupported
	}
	if err := b.ready(); err != nil {
		return err
	}
	return walker.walkInterfaceAddressTypes(ctx, b.boundedVisit(visit))
}

func (b *snmpPollBudgetConn) boundedVisit(visit gosnmp.WalkFunc) gosnmp.WalkFunc {
	return func(row gosnmp.SnmpPDU) error {
		if err := b.ready(); err != nil {
			return err
		}
		if err := b.consume(row); err != nil {
			return err
		}
		return visit(row)
	}
}

func (b *snmpPollBudgetConn) ready() error {
	if b.err != nil {
		return b.err
	}
	if err := b.ctx.Err(); err != nil {
		b.err = err
		return err
	}
	return nil
}

func (b *snmpPollBudgetConn) consume(row gosnmp.SnmpPDU) error {
	valueBytes := 16 // numeric and other fixed-size values
	switch value := row.Value.(type) {
	case []byte:
		valueBytes = len(value)
	case string:
		valueBytes = len(value)
	}
	if valueBytes > snmpMaxValueBytes {
		b.err = fmt.Errorf("%w: value exceeds %d bytes", errSNMPPollBudget, snmpMaxValueBytes)
		return b.err
	}
	b.rows++
	b.bytes += len(row.Name) + valueBytes
	if b.rows > snmpMaxPollRows || b.bytes > snmpMaxPollBytes {
		b.err = fmt.Errorf("%w: rows=%d bytes=%d", errSNMPPollBudget, b.rows, b.bytes)
		return b.err
	}
	return nil
}
