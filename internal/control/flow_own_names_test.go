// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// companyNameServer knows two computers, writes down what it is asked, and never answers for a third.
type companyNameServer struct {
	mu    sync.Mutex
	asked []string
}

func (c *companyNameServer) LookupAddr(ctx context.Context, address string) ([]string, error) {
	c.mu.Lock()
	c.asked = append(c.asked, address)
	c.mu.Unlock()
	switch address {
	case "10.22.0.20":
		return []string{"nas-b.corp.test."}, nil
	case "fd00::7":
		return []string{"printer.corp.test."}, nil
	case "10.99.0.1":
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return nil, fmt.Errorf("no such name")
}

// The evaluators' traffic was a list of bare addresses, although the company's name server knew every computer
// (DPR-1383). A public address is never asked for: that would tell an outside name server whom somebody talks to.
func TestTrafficNamesTheComputersThatTheCompanyKnows(t *testing.T) {
	server := &companyNameServer{}
	s := testServer(fakePinger{})
	first := tenancy.DefaultTenantID.String()
	as := func(tenant string) context.Context {
		return auth.WithPrincipal(t.Context(), &auth.Principal{TenantID: tenant, UserID: "u1", Permissions: map[string]bool{permFlowRead: true}})
	}
	ctx := as(first)
	rows := func() []flowstore.TopRow {
		return []flowstore.TopRow{{Key: "10.22.0.20", Detail: "203.0.113.9"}, {Key: "fd00::7", Detail: "10.22.0.20"}, {Key: "10.1.1.1", Detail: "100.64.0.1"}, {Key: "10.99.0.1", Detail: "127.0.0.1"}}
	}
	off := rows()
	s.nameAddresses(ctx, first, flowstore.ByPair, off)
	if off[0].Name != "" || len(server.asked) != 0 {
		t.Fatalf("nobody asked for names, and %+v came of %q", off, server.asked)
	}
	s.privateNames = newReverseNames(server)
	for range 2 {
		began, got := time.Now(), rows()
		s.nameAddresses(ctx, first, flowstore.ByPair, got)
		if got[0].Name != "nas-b.corp.test" || got[0].DetailName != "" || got[1].Name != "printer.corp.test" || got[1].DetailName != "nas-b.corp.test" || got[2].Name != "" || got[3].Name != "" {
			t.Errorf("the names are %+v", got)
		}
		if took := time.Since(began); took > 10*ownNamesBudget {
			t.Errorf("a silent name server held the page up for %s", took)
		}
	}
	slices.Sort(server.asked)
	if want := []string{"10.1.1.1", "10.22.0.20", "10.99.0.1", "10.99.0.1", "fd00::7"}; !slices.Equal(server.asked, want) {
		t.Errorf("the name server was asked for %q, want each private address once, and the silent one again", server.asked)
	}
	// Another organization on the same server sends records with addresses of its choice, and learns nothing.
	const guest = "22222222-2222-4222-8222-222222222222"
	asked, theirs := len(server.asked), rows()
	s.nameAddresses(as(guest), guest, flowstore.ByPair, theirs)
	if theirs[0].Name != "" || theirs[1].Name != "" || len(server.asked) != asked {
		t.Errorf("another organization reads the names of this one's computers: %+v", theirs)
	}
	totals := []flowstore.TopRow{{Key: "10.22.0.20"}}
	s.nameAddresses(ctx, first, flowstore.ByExporter, totals)
	if totals[0].Name != "" {
		t.Error("a list of something else than addresses got names")
	}
}

func TestOwnNamesNeedAServerOfOneOrganization(t *testing.T) {
	for profile, ok := range map[string]bool{"single": true, "multi-tenant": false} {
		_, err := config.Load(func(key string) string {
			return map[string]string{"PROBECTL_DATABASE_URL": "postgres://localhost/x", "PROBECTL_OWN_RDNS": "true", "PROBECTL_DEPLOYMENT_PROFILE": profile}[key]
		})
		if refused := err != nil && strings.Contains(err.Error(), "PROBECTL_OWN_RDNS"); refused == ok {
			t.Errorf("profile %s: %v", profile, err)
		}
	}
}
