// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package crypto

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestParseInternalDestination(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"alerts.corp.example", "alerts.corp.example", true},
		{"  Hooks.Internal.  ", "hooks.internal", true},
		{"10.20.30.40", "10.20.30.40", true},
		{"10.20.0.0/16", "10.20.0.0/16", true},
		{"10.20.30.0/24", "10.20.30.0/24", true},
		{"192.168.1.7", "192.168.1.7", true},
		{"100.64.1.0/24", "100.64.1.0/24", true},
		{"fd00:1:2:3::/64", "fd00:1:2:3::/64", true},
		{"::ffff:10.1.2.3", "10.1.2.3", true},
		{"10.0.0.0/8", "", false},                  // too wide
		{"fd00::/16", "", false},                   // too wide
		{"127.0.0.1", "", false},                   // loopback
		{"169.254.169.254", "", false},             // cloud metadata
		{"169.254.0.0/16", "", false},              // link-local
		{"::1", "", false},                         // loopback
		{"fe80::1", "", false},                     // link-local
		{"0.0.0.0", "", false},                     // unspecified
		{"8.8.8.8", "", false},                     // public needs no approval
		{"172.15.0.0/16", "", false},               // public, outside 172.16/12
		{"*.corp.example", "", false},              // no wildcard
		{"localhost", "", false},                   // loopback by name
		{"hooks.localhost", "", false},             // loopback by name
		{"0x7f000001", "", false},                  // smuggled address
		{"2130706433", "", false},                  // smuggled address
		{"https://hooks.corp.example/", "", false}, // a URL is not an entry
		{"", "", false},
	} {
		d, err := ParseInternalDestination(tc.in)
		if (err == nil) != tc.ok || (tc.ok && d.String() != tc.want) {
			t.Errorf("ParseInternalDestination(%q) = %q, %v; want %q ok=%v", tc.in, d.String(), err, tc.want, tc.ok)
		}
	}
}

func approved(t *testing.T, entries ...string) InternalDestinations {
	t.Helper()
	var ds InternalDestinations
	for _, e := range entries {
		d, err := ParseInternalDestination(e)
		if err != nil {
			t.Fatal(err)
		}
		ds = append(ds, d)
	}
	return ds
}

func TestInternalDestinationsPermitOnlyWhatWasApproved(t *testing.T) {
	ds := approved(t, "hooks.corp.example", "10.20.30.0/24")
	for host, want := range map[string]bool{
		"hooks.corp.example": true, "HOOKS.corp.example.": true, "other.corp.example": false,
		"10.20.30.9": true, "10.20.31.9": false, "[::ffff:10.20.30.9]": true,
		"127.0.0.1": false, "169.254.169.254": false,
	} {
		if got := ds.PermitsHost(host); got != want {
			t.Errorf("PermitsHost(%q) = %v, want %v", host, got, want)
		}
	}
	if (InternalDestinations{}).Covers("10.20.30.9") {
		t.Error("an empty list must cover nothing")
	}
}

// The approved client still refuses unapproved and always-forbidden addresses
// at dial time, before any socket opens.
func TestInternalClientDialStaysGuarded(t *testing.T) {
	ds := approved(t, "10.20.30.0/24")
	c, err := GuardedHTTPClientForInternal(time.Second, "", ds, "10.20.30.9")
	if err != nil {
		t.Fatal(err)
	}
	dial := c.Transport.(*http.Transport).DialContext
	for _, addr := range []string{"10.20.31.9:443", "127.0.0.1:443", "169.254.169.254:443", "[::1]:443",
		"[::127.0.0.1]:443", "[64:ff9b::a9fe:a9fe]:443", "[64:ff9b::a14:1f09]:443", "[2002:7f00:1::]:443"} {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_, err := dial(ctx, "tcp", addr)
		cancel()
		if err == nil || !strings.Contains(err.Error(), "private/link-local/reserved") {
			t.Errorf("dial %s = %v, want the SSRF guard's refusal", addr, err)
		}
	}
	// An approved address passes the guard; the dial then fails on the network
	// (nothing listens there), not on the guard.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := dial(ctx, "tcp", "10.20.30.9:443"); err != nil && strings.Contains(err.Error(), "private/link-local/reserved") {
		t.Errorf("an approved address was refused by the guard: %v", err)
	}
	if c.CheckRedirect == nil || c.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Error("an approved client must not follow redirects")
	}
	// The default guarded client keeps refusing the same approved address.
	def := GuardedHTTPClient(time.Second).Transport.(*http.Transport).DialContext
	fresh, cancelFresh := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancelFresh()
	if _, err := def(fresh, "tcp", "10.20.30.9:443"); err == nil || !strings.Contains(err.Error(), "private/link-local/reserved") {
		t.Errorf("default client dial = %v, want refusal", err)
	}
}

func TestInternalClientByHostnameAdmitsInternalButNeverLoopback(t *testing.T) {
	ds := approved(t, "hooks.corp.example")
	c, err := GuardedHTTPClientForInternal(time.Second, "", ds, "hooks.corp.example")
	if err != nil {
		t.Fatal(err)
	}
	dial := c.Transport.(*http.Transport).DialContext
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := dial(ctx, "tcp", "127.0.0.1:443"); err == nil || !strings.Contains(err.Error(), "private/link-local/reserved") {
		t.Errorf("an approved hostname resolving to loopback must still be refused: %v", err)
	}
	fresh, cancelFresh := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancelFresh()
	if _, err := dial(fresh, "tcp", "10.9.9.9:443"); err != nil && strings.Contains(err.Error(), "private/link-local/reserved") {
		t.Errorf("an approved hostname's internal address was refused: %v", err)
	}
}
