// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/bus"
)

// FX-48 (F34): registering a collector for a tenant whose residency plane has
// its own brokers names those brokers and the collector's setting; a tenant
// on the default bus gets no extra line; an unresolvable residency says the
// lanes are refused.
func TestCollectorRegistrationNamesThePlanesBrokers(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() { bus.SetNamespaceRouter(nil) })

	bus.SetNamespaceRouter(nil)
	if line := collectorBrokersLine(ctx, "flow", "t-acme"); line != "" {
		t.Fatalf("without residency routing: %q", line)
	}
	bus.SetNamespaceRouter(laneBrokers{
		"t-eu":     {"eu", []string{"kafka-eu-1:9093", "kafka-eu-2:9093"}, nil},
		"t-pooled": {},
		"t-ap":     {"ap", nil, errors.New("plane \"ap\" is not configured")},
	})
	for _, tc := range []struct{ plane, ns, want, refuse string }{
		{"flow", "t-eu", "bus: {brokers: [kafka-eu-1:9093, kafka-eu-2:9093]}   (PROBECTL_FLOW_BUS_BROKERS; residency plane eu", ""},
		{"ebpf", "t-eu", "(PROBECTL_EBPF_BUS_BROKERS;", ""},
		{"device", "t-eu", "(PROBECTL_DEVICE_BUS_BROKERS;", ""},
		{"endpoint", "t-eu", "(PROBECTL_ENDPOINT_BUS_BROKERS;", ""},
		{"flow", "t-pooled", "", ""},
		{"flow", "t-ap", "bus brokers: unresolved (plane \"ap\" is not configured); the control plane refuses this tenant's lanes", "brokers: ["},
	} {
		line := collectorBrokersLine(ctx, tc.plane, tc.ns)
		if (tc.want == "") != (line == "") || !strings.Contains(line, tc.want) || (tc.refuse != "" && strings.Contains(line, tc.refuse)) {
			t.Errorf("%s collector of %s: %q, want %q", tc.plane, tc.ns, line, tc.want)
		}
	}
}

// laneBrokers is a residency router that only names brokers.
type laneBrokers map[string]struct {
	plane   string
	brokers []string
	err     error
}

func (l laneBrokers) BusFor(context.Context, string) (bus.Bus, error) { return nil, nil }

func (l laneBrokers) Buses() map[string]bus.Bus { return nil }

func (l laneBrokers) LaneBrokers(_ context.Context, ns string) (string, []string, error) {
	return l[ns].plane, l[ns].brokers, l[ns].err
}
