// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package bus

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/ctlplne/probectl/internal/testsupport"
)

// TestNATSTenantPrincipalCannotCrossBrokerLane exercises the production ACL
// shape against a real TLS NATS server. A Go-side subject check alone would be
// bypassable by a malicious direct-bus sender; these raw-client checks prove
// the broker refuses the same attempted publication and subscription.
func TestNATSTenantPrincipalCannotCrossBrokerLane(t *testing.T) {
	server := os.Getenv("PROBECTL_TEST_NATS_TENANT_URL")
	ca := os.Getenv("PROBECTL_TEST_NATS_TENANT_CA")
	controlPassword := os.Getenv("PROBECTL_TEST_NATS_CONTROL_PASSWORD")
	aPassword := os.Getenv("PROBECTL_TEST_NATS_TENANT_A_PASSWORD")
	if server == "" || ca == "" || controlPassword == "" || aPassword == "" {
		testsupport.SkipOrFatal(t, "tenant NATS TLS server, CA and dummy credentials are required")
	}
	adminSec := Security{TLSEnabled: true, CAFile: ca, SASLUser: "probectl-control", SASLPassword: controlPassword}
	adminOpts, err := adminSec.natsOpts()
	if err != nil {
		t.Fatal(err)
	}
	// Docker may report the in-container health endpoint before its loopback
	// published port is routed by the host. Wait for the authenticated NATS
	// handshake itself, which also refuses a stale control credential.
	var probe *nats.Conn
	deadline := time.Now().Add(10 * time.Second)
	for {
		probe, err = nats.Connect(server, append(adminOpts, nats.Timeout(time.Second))...)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("control broker credential failed direct authentication: %v", err)
	}
	probe.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	admin, err := NewNATS([]string{server}, StreamPolicy{}, 32, adminOpts...)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	const ownTopic = "probectl.t-a.network.results"
	const victimTopic = "probectl.t-b.network.results"
	if _, err := admin.EnsureTopics(ctx, []string{ownTopic, victimTopic}, 1, 1); err != nil {
		t.Fatal(err)
	}
	stream, err := admin.js.Stream(ctx, streamName(ownTopic))
	if err != nil {
		t.Fatal(err)
	}
	before, err := stream.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	producerSec := Security{TLSEnabled: true, CAFile: ca, SASLUser: "tenant-t-a", SASLPassword: aPassword}
	if oldPassword := os.Getenv("PROBECTL_TEST_NATS_TENANT_A_OLD_PASSWORD"); oldPassword != "" {
		oldSec := producerSec
		oldSec.SASLPassword = oldPassword
		oldOpts, err := oldSec.natsOpts()
		if err != nil {
			t.Fatal(err)
		}
		old, err := nats.Connect(server, append(oldOpts, nats.Timeout(2*time.Second))...)
		if err == nil {
			old.Close()
			t.Fatal("rotated tenant password still authenticates")
		}
	}
	producerBus, err := NewTenantProducer("nats", []string{server}, producerSec, "tenant-a", "t-a")
	if err != nil {
		t.Fatal(err)
	}
	producer := producerBus.(*NATS)
	defer producer.Close()
	if err := producer.Publish(ctx, ownTopic, TenantKey("tenant-a", "agent-a"), []byte("own")); err != nil {
		t.Fatal(err)
	}
	if err := producer.Flush(ctx); err != nil {
		t.Fatalf("tenant producer's JetStream acknowledgment failed: %v", err)
	}
	if err := producer.Publish(ctx, victimTopic, TenantKey("tenant-a", "agent-a"), []byte("foreign")); err == nil {
		t.Fatal("tenant producer accepted a foreign subject")
	}
	if err := producer.Publish(ctx, ownTopic, TenantKey("tenant-b", "agent-b"), []byte("foreign key")); err == nil {
		t.Fatal("tenant producer accepted a foreign tenant key")
	}
	if err := producer.Subscribe(ctx, ownTopic, "forbidden", func(context.Context, Message) error { return nil }); err == nil {
		t.Fatal("tenant producer can subscribe")
	}
	if _, err := producer.EnsureTopics(ctx, []string{ownTopic}, 1, 1); err == nil {
		t.Fatal("tenant producer can administer streams")
	}
	info, err := stream.Info(ctx)
	if err != nil || info.State.Msgs != before.State.Msgs+1 {
		t.Fatalf("own-lane durable message count = %v, %v; want %d", info, err, before.State.Msgs+1)
	}

	// Connect outside the product wrapper: a compromised producer can call NATS
	// directly, so the broker ACL itself must reject cross-tenant actions.
	rawOpts, err := producerSec.natsOpts()
	if err != nil {
		t.Fatal(err)
	}
	denials := make(chan error, 8)
	rawOpts = append(rawOpts, nats.CustomInboxPrefix("_INBOX.tenant-t-a"),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) {
			select {
			case denials <- err:
			default:
			}
		}))
	raw, err := nats.Connect(server, rawOpts...)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.SubscribeSync(victimTopic); err != nil {
		t.Fatal(err)
	}
	if err := raw.FlushTimeout(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	wantBrokerDenial(t, denials)
	if err := raw.Publish(victimTopic, []byte("unauthorized")); err != nil {
		t.Fatal(err)
	}
	if err := raw.FlushTimeout(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	wantBrokerDenial(t, denials)
	if err := raw.Publish("$JS.API.STREAM.LIST", nil); err != nil {
		t.Fatal(err)
	}
	if err := raw.FlushTimeout(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	wantBrokerDenial(t, denials)
}

func wantBrokerDenial(t *testing.T, denials <-chan error) {
	t.Helper()
	select {
	case err := <-denials:
		if !strings.Contains(strings.ToLower(err.Error()), "permissions violation") {
			t.Fatalf("broker denial = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("broker did not deny cross-tenant subject")
	}
}
