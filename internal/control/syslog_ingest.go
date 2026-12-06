// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/siem"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// deviceSyslogSink adapts the authenticated TLS syslog receiver (internal/siem)
// onto the tenant-scoped device syslog store the control plane serves at
// GET /v1/device/syslog. The receiver stamps the tenant from the authenticated
// source (never the payload); this sink only translates the normalized event
// and persists it through the SAME OpsStore the API reads, so an accepted line
// surfaces on the read path (RTP-09). Tenant isolation stays a storage-layer
// property: the row carries the receiver's resolved tenant_id (docs/guardrails.md
// G7-1).
type deviceSyslogSink struct {
	ops device.OpsStore
}

type deviceSignedSyslogSink struct{ *deviceSyslogSink }

type authenticatedSyslogPatternStore interface {
	RecordSyslogForPatternSource(context.Context, device.SyslogEvent, device.SyslogPatternSource) (device.SyslogEvent, error)
}

type authenticatedSyslogReplayStore interface {
	RecordSignedSyslogForPatternSource(context.Context, device.SyslogEvent, device.SyslogPatternSource, string, time.Time) (device.SyslogEvent, error)
	PruneSyslogReplays(context.Context, string) error
}

// NewDeviceSyslogSink wires the authenticated TLS syslog receiver's store onto
// the control plane's device syslog read path (RTP-09). ops is the same
// tenant-scoped store GET /v1/device/syslog reads (Server.DeviceOps()).
func NewDeviceSyslogSink(ops device.OpsStore) siem.SyslogStore {
	base := &deviceSyslogSink{ops: ops}
	if _, ok := ops.(authenticatedSyslogReplayStore); ok {
		return &deviceSignedSyslogSink{base}
	}
	return base
}

// RecordSyslog implements siem.SyslogStore: it maps the normalized, authenticated
// siem event onto a device.SyslogEvent and persists it tenant-scoped.
func (s *deviceSyslogSink) RecordSyslog(ctx context.Context, ev siem.SyslogEvent) (siem.SyslogEvent, error) {
	return s.record(ctx, ev, "", time.Time{})
}

// RecordSignedSyslog consumes a nonce in the same tenant transaction as the
// event and fault queue. A backend without that operation fails closed.
func (s *deviceSignedSyslogSink) RecordSignedSyslog(ctx context.Context, ev siem.SyslogEvent, nonce string, signedAt time.Time) (siem.SyslogEvent, error) {
	if nonce == "" || signedAt.IsZero() {
		return siem.SyslogEvent{}, errors.New("syslog signed frame has no nonce or timestamp")
	}
	return s.record(ctx, ev, nonce, signedAt)
}

func (s *deviceSignedSyslogSink) PruneSyslogReplays(ctx context.Context, tenant string) error {
	return s.ops.(authenticatedSyslogReplayStore).PruneSyslogReplays(ctx, tenant)
}

func (s *deviceSyslogSink) record(ctx context.Context, ev siem.SyslogEvent, nonce string, signedAt time.Time) (siem.SyslogEvent, error) {
	deviceName := strings.TrimSpace(ev.Hostname)
	if deviceName == "" {
		deviceName = strings.TrimSpace(ev.SourceName)
	}
	message := ev.Message
	if strings.TrimSpace(message) == "" {
		// The device store requires a non-empty message; a NILVALUE RFC 5424 MSG
		// still produces a record (severity/host/app are the signal) rather than
		// being dropped.
		message = "-"
	}
	version := 0
	if ev.Format == "rfc5424" {
		version = 1
	}
	row := device.SyslogEvent{
		TenantID:      ev.TenantID,
		Device:        deviceName,
		SourceAddress: ev.SourceAddress,
		Facility:      ev.Facility,
		Severity:      ev.Severity,
		SeverityText:  device.SyslogSeverityText(ev.Severity),
		Version:       version,
		Hostname:      ev.Hostname,
		AppName:       ev.AppName,
		Message:       message,
		Labels:        deviceSyslogLabels(ev),
		ObservedAt:    ev.ReceivedAt,
	}
	var stored device.SyslogEvent
	var err error
	if writer, ok := s.ops.(authenticatedSyslogPatternStore); ok {
		if bound, present := tenancy.FromContext(ctx); present && bound.String() != ev.TenantID {
			return siem.SyslogEvent{}, tenancy.ErrNoTenant
		}
		ctx = tenancy.WithTenant(ctx, tenancy.ID(ev.TenantID))
		source := device.SyslogPatternSource{
			Family: ev.PatternFamily, Name: ev.SourceName, FaultDevice: ev.FaultDevice, RoutingInstance: ev.FaultInstance,
		}
		if nonce != "" {
			replayWriter, ok := s.ops.(authenticatedSyslogReplayStore)
			if !ok {
				return siem.SyslogEvent{}, errors.New("syslog store has no atomic replay protection")
			}
			stored, err = replayWriter.RecordSignedSyslogForPatternSource(ctx, row, source, nonce, signedAt)
		} else {
			stored, err = writer.RecordSyslogForPatternSource(ctx, row, source)
		}
	} else {
		if nonce != "" {
			return siem.SyslogEvent{}, errors.New("syslog store has no atomic replay protection")
		}
		stored, err = s.ops.RecordSyslog(ctx, row)
	}
	if err != nil {
		if errors.Is(err, device.ErrSyslogReplay) {
			return siem.SyslogEvent{}, siem.ErrSyslogReplay
		}
		return siem.SyslogEvent{}, err
	}
	ev.ID = stored.ID
	return ev, nil
}

// deviceSyslogLabels carries a few non-sensitive provenance keys from the
// authenticated receiver onto the stored row for operator traceability.
func deviceSyslogLabels(ev siem.SyslogEvent) map[string]string {
	labels := map[string]string{
		"source_name": ev.SourceName,
		"auth_method": ev.AuthMethod,
		"format":      ev.Format,
	}
	if ev.ProcID != "" {
		labels["proc_id"] = ev.ProcID
	}
	if ev.MsgID != "" {
		labels["msg_id"] = ev.MsgID
	}
	return labels
}
