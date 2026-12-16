// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
)

// privateHostAddr is one of this host's own RFC 1918 addresses: a receiver on
// it is internal (the default guard refuses it) without being loopback (which
// no approval opens).
func privateHostAddr(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipnet.IP)
		if ok && ip.Unmap().Is4() && ip.Unmap().IsPrivate() {
			return ip.Unmap().String()
		}
	}
	testsupport.SkipOrFatal(t, "this host has no RFC 1918 address to run an internal receiver on")
	return ""
}

// An admin's approval lets that tenant's alerts reach an internal HTTPS
// receiver; the other tenant stays refused, the change is audited, and
// removing the entry refuses the next delivery.
func TestEgressAllowlistOpensOneInternalReceiverForOneTenant(t *testing.T) {
	srv, db := setupAPIServerWithLatest(t, nil)
	ctx := context.Background()
	tenantA, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("egress-a-%d", time.Now().UnixNano()), "Egress A")
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("egress-b-%d", time.Now().UnixNano()), "Egress B")
	if err != nil {
		t.Fatal(err)
	}

	host := privateHostAddr(t)
	ca, err := crypto.GenerateRootCA("probectl-test-receiver-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.IssueServerCert("receiver", []string{host}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caFile, certFile, keyFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	for f, b := range map[string][]byte{caFile: ca.CertPEM(), certFile: certPEM, keyFile: keyPEM} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	var received []string
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		testsupport.SkipOrFatal(t, "cannot listen on %s: %v", host, err)
	}
	receiver := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, string(body))
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() { _ = receiver.ServeTLS(ln, certFile, keyFile) }()
	t.Cleanup(func() { _ = receiver.Close() })
	hook := "https://" + ln.Addr().String() + "/hook"

	srv.WithAlertChannelDeps(alert.ChannelDeps{InternalClient: AlertInternalClient(db.Pool(), caFile)})
	h := srv.Handler()
	channelTest := func(tenant string) int {
		return apiReq(t, h, http.MethodPost, "/v1/alerts/test-channel", tenant, map[string]any{
			"rule_name": "internal bridge", "metric": "probectl_test_delivery",
			"channel": map[string]any{"type": "webhook", "url": hook},
		}).Code
	}
	deliveries := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(received)
	}

	if code := channelTest(tenantA.ID); code != http.StatusUnprocessableEntity || deliveries() != 0 {
		t.Fatalf("before approval: test-channel = %d with %d deliveries, want 422 and none", code, deliveries())
	}
	added := apiReq(t, h, http.MethodPost, "/v1/egress-allowlist", tenantA.ID, map[string]any{"entry": host, "note": "on-call bridge"})
	if added.Code != http.StatusCreated {
		t.Fatalf("approve %s: %d %s", host, added.Code, added.Body)
	}
	var entry store.EgressAllowEntry
	if err := json.Unmarshal(added.Body.Bytes(), &entry); err != nil || entry.Entry != host {
		t.Fatalf("approved entry = %+v (%v)", entry, err)
	}
	for _, bad := range []string{"169.254.169.254", "127.0.0.1", "10.0.0.0/8"} {
		if code := apiReq(t, h, http.MethodPost, "/v1/egress-allowlist", tenantA.ID, map[string]any{"entry": bad}).Code; code != http.StatusUnprocessableEntity {
			t.Errorf("approving %s = %d, want 422", bad, code)
		}
	}

	if code := channelTest(tenantA.ID); code != http.StatusAccepted || deliveries() != 1 {
		t.Fatalf("after approval: test-channel = %d with %d deliveries, want 202 and one", code, deliveries())
	}
	if !strings.Contains(received[0], "internal bridge") {
		t.Fatalf("the receiver got %q, want the alert payload", received[0])
	}
	if code := channelTest(tenantB.ID); code != http.StatusUnprocessableEntity || deliveries() != 1 {
		t.Fatalf("another tenant used a foreign approval: %d with %d deliveries", code, deliveries())
	}
	var listB egressAllowlistResponse
	if rec := apiReq(t, h, http.MethodGet, "/v1/egress-allowlist", tenantB.ID, nil); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &listB) != nil || len(listB.Items) != 0 {
		t.Fatalf("another tenant listed %s", rec.Body)
	}
	if code := apiReq(t, h, http.MethodDelete, "/v1/egress-allowlist/"+entry.ID, tenantB.ID, nil).Code; code != http.StatusNotFound {
		t.Fatalf("another tenant removed the entry: %d", code)
	}

	if code := apiReq(t, h, http.MethodDelete, "/v1/egress-allowlist/"+entry.ID, tenantA.ID, nil).Code; code != http.StatusNoContent {
		t.Fatalf("remove = %d", code)
	}
	if code := channelTest(tenantA.ID); code != http.StatusUnprocessableEntity || deliveries() != 1 {
		t.Fatalf("after removal: test-channel = %d with %d deliveries, want 422 and no new delivery", code, deliveries())
	}

	var actions []string
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantA.ID)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		rows, err := sc.Q.Query(ctx, `SELECT action FROM audit_events WHERE tenant_id = $1 AND action LIKE 'egress.%' ORDER BY seq`, tenantA.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a string
			if err := rows.Scan(&a); err != nil {
				return err
			}
			actions = append(actions, a)
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(actions, ",") != "egress.allowlist_add,egress.allowlist_remove" {
		t.Fatalf("audit = %v, want the add and the removal", actions)
	}
}
