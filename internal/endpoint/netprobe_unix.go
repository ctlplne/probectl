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
	"strconv"
	"time"

	"github.com/ctlplne/probectl/internal/path"
)

// newPlatformLastMileCollector traces the path with the system `traceroute -n`
// (numeric, so no DNS-leak of the hops; -q probes per hop; -w wait; -m max hops).
// Unprivileged traceroute uses UDP/ICMP as the OS allows. A system without the
// command, such as the agent's container image or a minimal Linux install, is
// traced with probectl's own engine; anything else that fails degrades to
// "unavailable" without panicking.
func newPlatformLastMileCollector(probes, maxHops int) LastMileCollector {
	return commandOrOwnTrace{
		command: cmdLastMileCollector{run: func(ctx context.Context, target string) (string, error) {
			return execText(ctx, "traceroute", "-n",
				"-q", strconv.Itoa(probes), "-w", "2", "-m", strconv.Itoa(maxHops), target)
		}},
		own: func(ctx context.Context, target string) (*path.Path, error) {
			return path.Run(ctx, path.Config{Target: target, Privileged: true, TraceCount: 1, ProbesPerHop: probes, MaxHops: maxHops, PerHopTimeout: 2 * time.Second})
		},
	}
}

// commandOrOwnTrace runs the system's traceroute, or probectl's own trace where
// there is none.
type commandOrOwnTrace struct {
	command LastMileCollector
	own     func(ctx context.Context, target string) (*path.Path, error)
}

func (c commandOrOwnTrace) Collect(ctx context.Context, target string) (LastMile, error) {
	lm, err := c.command.Collect(ctx, target)
	if !errors.Is(err, exec.ErrNotFound) {
		return lm, err
	}
	route, err := c.own(ctx, target)
	if err != nil {
		return LastMile{Target: target}, err
	}
	// Without the raw-socket permission only the target answers: no hop between.
	if route.MeasurementFidelity == nil || route.MeasurementFidelity.HopVisibility != "full" {
		return LastMile{Target: target}, errors.New("no traceroute command, and no permission (CAP_NET_RAW) to trace without it")
	}
	return lastMileFromPath(target, route), nil
}

// lastMileFromPath writes a trace the way a traceroute command would report it.
func lastMileFromPath(target string, route *path.Path) LastMile {
	lm := LastMile{Target: target, Reached: route.DestinationReached}
	for _, hop := range route.Hops {
		out := LastMileHop{Index: hop.TTL, LossPct: 100}
		if len(hop.Nodes) > 0 && hop.Nodes[0].Received > 0 {
			node := hop.Nodes[0]
			out.IP, out.Private, out.RTTMs, out.LossPct = node.IP, isPrivateIP(node.IP), node.RTTAvgMs, node.LossRatio*100
		}
		lm.Hops = append(lm.Hops, out)
	}
	return lm
}
