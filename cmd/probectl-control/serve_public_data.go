// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/ctlplne/probectl/internal/cluster"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/control"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/publicdata"
)

// publicRouteCollector is the public route collector that is read when nobody named another.
// Of those that publish one table for both families, the most networks give this one their
// full table: 17 for IPv4 and 12 for IPv6 in December 2026.
const publicRouteCollector = "route-views4"

// startPublicData builds the switches of the shared public data sources and follows what is
// chosen in the console. Everything they drive starts off.
func (rt *serveRuntime) startPublicData() {
	rt.publicData = control.BuildPublicData(rt.cfg, rt.db.Pool(), rt.log)
	rt.g.Go(func() error {
		if err := rt.publicData.Run(rt.gctx, control.PublicDataPoll); rt.gctx.Err() == nil {
			return err
		}
		return nil
	})
}

// buildable is the configuration with every source on that the console may turn on, so that
// what fetches it exists and waits for its switch.
func (rt *serveRuntime) buildable() *config.Config {
	cfg := *rt.cfg
	if cfg.PublicDataConsole {
		cfg.OutageFeedsEnabled = cfg.OutageFeedsEnabled || !rt.publicData.Fixed(publicdata.Outages)
		cfg.ThreatIntelEnabled = cfg.ThreatIntelEnabled || !rt.publicData.Fixed(publicdata.Threats)
	}
	return &cfg
}

// loop runs what follows a switch until the server stops.
func (rt *serveRuntime) loop(run func(context.Context) error) {
	rt.g.Go(func() error {
		if err := run(rt.gctx); rt.gctx.Err() == nil {
			return err
		}
		return nil
	})
}

// followNetworkSources adds the sources that the console may turn on to the ones that
// settings configured.
func (rt *serveRuntime) followNetworkSources(en *opendata.Enricher) error {
	if rt.cfg.PublicDataConsole && !rt.publicData.Fixed(publicdata.Networks) {
		run, health := control.PublicNetworks(en, rt.publicData.Switch(publicdata.Networks))
		rt.publicData.Watch(publicdata.Networks, health)
		rt.loop(run)
	} else {
		rt.publicData.Watch(publicdata.Networks, control.PublicNetworksHealth(rt.cfg, en))
	}
	if rt.cfg.FlowEnrichRPKIFile != "" {
		rt.publicData.Watch(publicdata.RouteOrigins, control.ValidatorFileHealth(en))
	}
	if rt.cfg.RPKIListEnabled || rt.cfg.PublicDataConsole && !rt.publicData.Fixed(publicdata.RouteOrigins) {
		run, health, err := control.PublicRouteOrigins(rt.cfg, en, rt.publicData.Switch(publicdata.RouteOrigins), rt.log)
		if err != nil {
			return fmt.Errorf("signed route origins: %w", err)
		}
		rt.publicData.Watch(publicdata.RouteOrigins, health)
		rt.loop(run)
	}
	return nil
}

// startPublicRoutes reads the public route tables: those the operator puts in the cache, or
// those the control plane downloads because a setting or the console says so.
func (rt *serveRuntime) startPublicRoutes() error {
	manual := !rt.cfg.BGPVisibilityFetch && (rt.cfg.BGPVisibilityCacheDir != "" || len(rt.cfg.BGPVisibilityCollectors) > 0)
	if !manual && !rt.cfg.BGPVisibilityFetch && (!rt.cfg.PublicDataConsole || rt.publicData.Fixed(publicdata.Routes)) {
		return nil
	}
	directory, collectors := rt.cfg.BGPVisibilityCacheDir, rt.cfg.BGPVisibilityCollectors
	if !manual {
		if directory == "" {
			directory = filepath.Join(rt.cfg.PublicDataDir, "routes")
		}
		if len(collectors) == 0 {
			collectors = []string{publicRouteCollector}
		}
	}
	routes, err := control.NewBGPVisibilitySupervisor(rt.srv, directory, collectors, rt.cfg.IncidentWindow, control.NotifyObserver(rt.dispatcher, rt.log))
	if err != nil {
		return fmt.Errorf("configure BGP visibility: %w", err)
	}
	if !manual {
		routes.Fetching()
	}
	rt.publicData.Watch(publicdata.Routes, routes.Health)
	return rt.singletons.Register("bgp-public-prefix-visibility", func(ctx context.Context, _ cluster.LeaseToken) error {
		return routes.RunWhile(ctx, rt.publicData.Switch(publicdata.Routes))
	})
}
