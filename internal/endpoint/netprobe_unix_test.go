// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build !windows

package endpoint

import (
	"context"
	"errors"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/path"
)

// A laptop without a traceroute command used to report no gateway and no
// provider, so its owner's slow evening could not be told from the network's.
func TestLastMileIsTracedWithoutATracerouteCommand(t *testing.T) {
	missing := cmdLastMileCollector{run: func(context.Context, string) (string, error) {
		return "", &exec.Error{Name: "traceroute", Err: exec.ErrNotFound}
	}}
	route := func(visibility string) *path.Path {
		return &path.Path{DestinationReached: true, MeasurementFidelity: &path.MeasurementFidelity{HopVisibility: visibility},
			Hops: []path.Hop{
				{TTL: 1, Nodes: []path.HopNode{{IP: "192.168.1.1", Sent: 3, Received: 3, RTTAvgMs: 2.5}}},
				{TTL: 2},
				{TTL: 3, Nodes: []path.HopNode{{IP: "203.0.113.1", Sent: 4, Received: 3, LossRatio: 0.25, RTTAvgMs: 11}}},
			}}
	}
	own := func(p *path.Path, err error) func(context.Context, string) (*path.Path, error) {
		return func(context.Context, string) (*path.Path, error) { return p, err }
	}
	ctx := context.Background()

	got, err := commandOrOwnTrace{command: missing, own: own(route("full"), nil)}.Collect(ctx, "example.com")
	want := LastMile{Target: "example.com", Reached: true, Hops: []LastMileHop{
		{Index: 1, IP: "192.168.1.1", Private: true, RTTMs: 2.5},
		{Index: 2, LossPct: 100},
		{Index: 3, IP: "203.0.113.1", RTTMs: 11, LossPct: 25},
	}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("own trace = %+v, %v; want %+v", got, err, want)
	}
	if gateway := gatewayFromLastMile(got); !gateway.Reachable || gateway.IP != "192.168.1.1" {
		t.Fatalf("the trace names no gateway: %+v", gateway)
	}

	if _, err := (commandOrOwnTrace{command: missing, own: own(route("destination_only"), nil)}).Collect(ctx, "example.com"); err == nil || !strings.Contains(err.Error(), "CAP_NET_RAW") {
		t.Fatalf("without the permission: %v, want it named", err)
	}
	refused := errors.New("no route")
	if _, err := (commandOrOwnTrace{command: missing, own: own(nil, refused)}).Collect(ctx, "example.com"); !errors.Is(err, refused) {
		t.Fatalf("a failed own trace: %v, want %v", err, refused)
	}

	// The system's command stays first, and its own failure is not papered over.
	failed := cmdLastMileCollector{run: func(context.Context, string) (string, error) { return "", errors.New("exit status 2") }}
	never := func(context.Context, string) (*path.Path, error) {
		t.Fatal("traced again although the system has a traceroute command")
		return nil, nil
	}
	if _, err := (commandOrOwnTrace{command: failed, own: never}).Collect(ctx, "example.com"); err == nil {
		t.Fatal("a failed traceroute was reported as measured")
	}
}
