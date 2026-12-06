// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"encoding/hex"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/siem"
	"github.com/ctlplne/probectl/internal/tenancy"
)

func TestSignedSyslogSinkRejectsReplayAcrossReceiversAndTenantScopes(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	store := device.NewPostgresOpsStore(f.pool)
	sink := NewDeviceSyslogSink(store)
	now := time.Now().UTC().Truncate(time.Second)
	const secret = "local-integration-only-hmac-secret"
	const nonce = "0123456789abcdef0123456789abcdef"
	line := []byte(`<34>1 2026-12-06T10:00:00Z edge firewall - link - down`)
	sources := []siem.SyslogSource{
		{Name: "edge", TenantID: f.tenants[0], Address: "192.0.2.1", HMACSecret: secret},
		{Name: "edge", TenantID: f.tenants[1], Address: "192.0.2.2", HMACSecret: secret},
	}
	newReceiver := func() *siem.SyslogReceiver {
		r, err := siem.NewSyslogReceiver(siem.SyslogReceiverConfig{Sources: sources, Now: func() time.Time { return now }}, sink)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	sign := func(tenant string) string {
		seconds := strconv.FormatInt(now.Unix(), 10)
		body := []byte("probectl-syslog-v2\n" + seconds + "\n" + nonce + "\n" + tenant + "\nedge\n" + string(line))
		return "v2=" + seconds + ":" + nonce + ":" + hex.EncodeToString(crypto.Sign([]byte(secret), body))
	}
	r := newReceiver()
	env := siem.SyslogEnvelope{Line: line, SourceAddress: "192.0.2.1:6514", Signature: sign(f.tenants[0]), ReceivedAt: now}
	wrong := tenancy.WithTenant(context.Background(), tenancy.ID(f.tenants[1]))
	if _, err := r.Record(wrong, env); !errors.Is(err, tenancy.ErrNoTenant) {
		t.Fatalf("sibling-bound context wrote a source tenant event: %v", err)
	}
	if _, err := r.Record(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if _, err := newReceiver().Record(context.Background(), env); !errors.Is(err, siem.ErrSyslogReplay) {
		t.Fatalf("replay after receiver restart = %v", err)
	}
	env.SourceAddress = "192.0.2.2:6514"
	if _, err := newReceiver().Record(context.Background(), env); !errors.Is(err, siem.ErrSyslogUnauthenticated) {
		t.Fatalf("sibling source accepted tenant A signature: %v", err)
	}
	env.Signature = sign(f.tenants[1])
	if _, err := newReceiver().Record(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range f.tenants {
		ctx := tenancy.WithTenant(context.Background(), tenancy.ID(tenant))
		rows, err := store.ListSyslog(ctx, tenant, device.OpsFilter{Limit: 10})
		if err != nil || len(rows) != 1 {
			t.Fatalf("tenant %s syslog rows = %d, err=%v", tenant, len(rows), err)
		}
	}
}
