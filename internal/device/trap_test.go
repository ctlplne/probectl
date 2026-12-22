// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

func TestSNMPTrapReceiverReplaysV2CV3FixturesTenantScopedAlerts(t *testing.T) {
	now := time.Date(2026, 6, 30, 13, 0, 0, 0, time.UTC)
	store := NewMemoryTrapStore(10)
	receiver, err := NewTrapReceiver(TrapReceiverConfig{
		TenantID: "tenant-a",
		AgentID:  "device-agent-1",
		Now:      func() time.Time { return now },
		Sources: []TrapSource{
			{
				Name:      "core-v2c",
				Address:   "127.0.0.1",
				Transport: TransportSNMPv2c,
				Credential: Credential{
					Community: "public-core",
				},
			},
			{
				Name:      "core-v3",
				Address:   "127.0.0.1",
				Transport: TransportSNMPv3,
				Credential: Credential{
					Username:  "trap-user",
					AuthProto: "sha",
					AuthPass:  "auth-password",
				},
			},
		},
	}, store)
	if err != nil {
		t.Fatal(err)
	}

	remote := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2162}
	v2c := snmpTrapFixtureV2C(t, "public-core", oidSNMPLinkDown, 7)
	event, alert, inserted, err := receiver.decodeAndRecord(context.Background(), v2c, remote)
	if err != nil {
		t.Fatal(err)
	}
	if !inserted {
		t.Fatal("first v2c trap should insert")
	}
	if event.TenantID != "tenant-a" || alert.TenantID != "tenant-a" {
		t.Fatalf("tenant stamping failed: event=%+v alert=%+v", event, alert)
	}
	if event.Kind != "snmp.trap.link_down" || event.Severity != "warning" || event.IfIndex != 7 {
		t.Fatalf("normalized v2c event = %+v", event)
	}
	if alert.EventID != event.ID || alert.Title != "SNMP link down" {
		t.Fatalf("alert row = %+v, event = %+v", alert, event)
	}
	if event.AuthPrincipal != "core-v2c" {
		t.Fatalf("v2c event stored secret community instead of source name: %+v", event)
	}

	if _, _, inserted, err := receiver.decodeAndRecord(context.Background(), v2c, remote); err != nil || inserted {
		t.Fatalf("duplicate v2c replay inserted=%v err=%v", inserted, err)
	}

	v3 := snmpTrapFixtureV3(t, "trap-user", "auth-password", oidSNMPColdStart, 0)
	event, alert, inserted, err = receiver.decodeAndRecord(context.Background(), v3, remote)
	if err != nil {
		t.Fatal(err)
	}
	if !inserted {
		t.Fatal("first v3 trap should insert")
	}
	if event.Version != "snmpv3" || event.AuthPrincipal != "trap-user" || event.Kind == "" {
		t.Fatalf("normalized v3 event = %+v", event)
	}
	if alert.EventID != event.ID || alert.TenantID != "tenant-a" {
		t.Fatalf("v3 alert = %+v", alert)
	}

	if got := len(store.listTrapEvents("tenant-a")); got != 2 {
		t.Fatalf("tenant-a events = %d, want 2", got)
	}
	if got := len(store.listTrapAlerts("tenant-a")); got != 2 {
		t.Fatalf("tenant-a alerts = %d, want 2", got)
	}
	if got := len(store.listTrapEvents("tenant-b")); got != 0 {
		t.Fatalf("tenant-b events = %d, want 0", got)
	}
	if got := len(store.listTrapAlerts("tenant-b")); got != 0 {
		t.Fatalf("tenant-b alerts = %d, want 0", got)
	}
}

func TestSNMPTrapReceiverRejectsUnauthenticatedFixtures(t *testing.T) {
	store := NewMemoryTrapStore(10)
	receiver, err := NewTrapReceiver(TrapReceiverConfig{
		TenantID: "tenant-a",
		Sources: []TrapSource{{
			Name:       "core-v2c",
			Transport:  TransportSNMPv2c,
			Credential: Credential{Community: "public-core"},
		}},
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	remote := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2162}
	if _, _, _, err := receiver.decodeAndRecord(context.Background(), snmpTrapFixtureV2C(t, "wrong", oidSNMPLinkUp, 7), remote); err == nil {
		t.Fatal("wrong v2c community should fail closed")
	}
	if got := len(store.listTrapEvents("tenant-a")); got != 0 {
		t.Fatalf("events after rejected trap = %d, want 0", got)
	}
}

func TestSNMPTrapLiveCallbackSurfacesSafeBoundedHealth(t *testing.T) {
	now := time.Date(2026, 7, 26, 12, 0, 0, 0, time.UTC)
	var logs bytes.Buffer
	var storeCalls int
	store := trapStoreFunc(func(_ context.Context, event TrapEvent, alert TrapAlert) (TrapEvent, TrapAlert, bool, error) {
		storeCalls++
		if event.RequestID == 2 {
			return TrapEvent{}, TrapAlert{}, false, errors.New("db-password=store-secret raw-varbind=private")
		}
		return event, alert, true, nil
	})
	receiver, err := NewTrapReceiver(TrapReceiverConfig{
		TenantID: "tenant-a",
		AgentID:  "device-agent-1",
		Now:      func() time.Time { return now },
		Log:      slog.New(slog.NewJSONHandler(&logs, nil)),
		Sources: []TrapSource{{
			Name:       "core-v2c",
			Transport:  TransportSNMPv2c,
			Credential: Credential{Community: "community-secret"},
		}},
	}, store)
	if err != nil {
		t.Fatal(err)
	}

	remote := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2162}
	good := &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "community-secret",
		RequestID: 1,
		Variables: snmpTrapVarBinds(oidSNMPLinkUp, 7),
	}
	receiver.handleLivePacket(context.Background(), good, remote)

	rejected := *good
	rejected.Community = "wrong-community-secret"
	receiver.handleLivePacket(context.Background(), &rejected, remote)
	receiver.handleLivePacket(context.Background(), &rejected, remote)

	persistFailed := *good
	persistFailed.RequestID = 2
	receiver.handleLivePacket(context.Background(), &persistFailed, remote)

	// This is the exact fixed-format callback used by gosnmp's UDP listener
	// when UnmarshalTrap rejects a datagram. The logger must ignore its error
	// argument rather than risk formatting packet-derived data.
	receiver.params.Logger.Printf(
		"TrapListener: error in UnmarshalTrap %s\n",
		errors.New("raw-packet=private auth-password=secret"),
	)

	got := receiver.healthSnapshot()
	if got.Accepted != 1 || got.Rejected != 2 || got.ParseFailed != 1 ||
		got.RateLimited != 0 || got.PersistenceFailed != 1 {
		t.Fatalf("live trap health = %+v", got)
	}
	if storeCalls != 2 {
		t.Fatalf("store calls = %d, want 2 (accepted + persistence failure only)", storeCalls)
	}

	text := logs.String()
	for _, want := range []string{
		`"tenant_id":"tenant-a"`,
		`"listener":"snmp_trap"`,
		`"error_class":"rejected"`,
		`"error_class":"parse_failed"`,
		`"error_class":"persistence_failed"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("safe trap log missing %q:\n%s", want, text)
		}
	}
	if got := strings.Count(text, `"error_class":"rejected"`); got != 1 {
		t.Fatalf("rejected warning count = %d, want 1 bounded warning:\n%s", got, text)
	}
	for _, forbidden := range []string{
		"community-secret",
		"wrong-community-secret",
		"store-secret",
		"raw-varbind",
		"raw-packet",
		"auth-password",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("trap log leaked %q:\n%s", forbidden, text)
		}
	}
}

func TestSNMPTrapReceiverRequiresAuthenticatedSources(t *testing.T) {
	if _, err := NewTrapReceiver(TrapReceiverConfig{
		TenantID: "tenant-a",
		Sources:  []TrapSource{{Name: "no-auth", Transport: TransportSNMPv3, Credential: Credential{Username: "u"}}},
	}, NewMemoryTrapStore(1)); err == nil {
		t.Fatal("snmpv3 trap source without auth pass must fail")
	}
	if _, err := NewTrapReceiver(TrapReceiverConfig{
		TenantID: "tenant-a",
		Sources:  []TrapSource{{Name: "bad-v2c", Transport: TransportSNMPv2c}},
	}, NewMemoryTrapStore(1)); err == nil {
		t.Fatal("snmpv2c trap source without community must fail")
	}
}

// A v2c community crosses the network readable, so each such source is named in
// the log at start. The community itself never is.
func TestSNMPTrapReceiverWarnsAboutReadableCommunities(t *testing.T) {
	var logged bytes.Buffer
	if _, err := NewTrapReceiver(TrapReceiverConfig{
		TenantID: "tenant-a", Log: slog.New(slog.NewTextHandler(&logged, nil)),
		Sources: []TrapSource{
			{Name: "old-switch", Transport: TransportSNMPv2c, Credential: Credential{Community: "placeholder-community"}},
			{Name: "core-router", Transport: TransportSNMPv3, Credential: Credential{Username: "u", AuthPass: "placeholder-auth"}},
		},
	}, NewMemoryTrapStore(1)); err != nil {
		t.Fatal(err)
	}
	out := logged.String()
	if strings.Count(out, "level=WARN") != 1 || !strings.Contains(out, "old-switch") || strings.Contains(out, "core-router") {
		t.Fatalf("warnings:\n%s", out)
	}
	if strings.Contains(out, "placeholder-community") {
		t.Fatal("the log holds the community")
	}
}

type trapStoreFunc func(context.Context, TrapEvent, TrapAlert) (TrapEvent, TrapAlert, bool, error)

func (f trapStoreFunc) RecordTrap(ctx context.Context, event TrapEvent, alert TrapAlert) (TrapEvent, TrapAlert, bool, error) {
	return f(ctx, event, alert)
}

func snmpTrapFixtureV2C(t *testing.T, community, trapOID string, ifIndex uint32) []byte {
	t.Helper()
	packet := &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: community,
		PDUType:   gosnmp.SNMPv2Trap,
		RequestID: 1001,
		Variables: snmpTrapVarBinds(trapOID, ifIndex),
	}
	raw, err := packet.MarshalMsg()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// snmpTrapFixtureEngineID is a valid RFC3411 SnmpEngineID (5–32 octets) used by
// the v3 fixtures so they are authenticated the way a real router trap is.
const snmpTrapFixtureEngineID = "\x80\x00\x1f\x88\x80\xde\xad\xbe\xef"

func snmpTrapFixtureV3(t *testing.T, user, authPass, trapOID string, ifIndex uint32) []byte {
	return snmpTrapFixtureV3WithPrivacy(t, user, authPass, "", trapOID, ifIndex)
}

func snmpTrapFixtureV3WithPrivacy(t *testing.T, user, authPass, privPass, trapOID string, ifIndex uint32) []byte {
	t.Helper()
	capture, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Close()
	port := uint16(capture.LocalAddr().(*net.UDPAddr).Port)

	sp := &gosnmp.UsmSecurityParameters{
		UserName:                 user,
		AuthenticationProtocol:   gosnmp.SHA,
		AuthenticationPassphrase: authPass,
		// A real router trap is the authoritative engine and carries its own
		// engine id; without one gosnmp emits an UNauthenticated datagram (flags
		// noAuthNoPriv) whose HMAC nothing verifies. Set it so the fixture is a
		// genuinely signed AuthNoPriv or AuthPriv trap (ING-04).
		AuthoritativeEngineID:    snmpTrapFixtureEngineID,
		AuthoritativeEngineBoots: 1,
		AuthoritativeEngineTime:  1,
	}
	flags := gosnmp.AuthNoPriv
	if privPass != "" {
		sp.PrivacyProtocol = gosnmp.AES
		sp.PrivacyPassphrase = privPass
		flags = gosnmp.AuthPriv
	}
	sender := &gosnmp.GoSNMP{
		Target:             "127.0.0.1",
		Port:               port,
		Version:            gosnmp.Version3,
		Timeout:            time.Second,
		Retries:            0,
		SecurityModel:      gosnmp.UserSecurityModel,
		SecurityParameters: sp,
		MsgFlags:           flags,
	}
	if err := sender.Connect(); err != nil {
		t.Fatal(err)
	}
	defer sender.Conn.Close()
	sendErr := make(chan error, 1)
	go func() {
		_, err := sender.SendTrap(gosnmp.SnmpTrap{Variables: snmpTrapVarBinds(trapOID, ifIndex)})
		sendErr <- err
	}()
	if err := capture.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, _, err := capture.ReadFromUDP(buf)
	if err != nil {
		select {
		case send := <-sendErr:
			if send != nil {
				t.Fatalf("capture read failed after send error %v: %v", send, err)
			}
		default:
		}
		t.Fatal(err)
	}
	<-sendErr // v3 SendTrap may report a post-send timeout; the datagram is the fixture.
	return append([]byte(nil), buf[:n]...)
}

func snmpTrapVarBinds(trapOID string, ifIndex uint32) []gosnmp.SnmpPDU {
	out := []gosnmp.SnmpPDU{
		{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: uint32(12345)},
		{Name: oidSNMPTrapOID0, Type: gosnmp.ObjectIdentifier, Value: trapOID},
	}
	if ifIndex > 0 {
		out = append(out, gosnmp.SnmpPDU{Name: oidIfIndex + "." + strconv.Itoa(int(ifIndex)), Type: gosnmp.Integer, Value: int(ifIndex)})
	}
	return out
}
