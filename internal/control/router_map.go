// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/topology"
)

const (
	routerMapEvery    = 30 * time.Second
	routerMapNetworks = 1000
)

// RouterMap puts the networks that the tenants' own routers know on the map of networks. A router with the table of the
// whole internet would push everything else off it, so beyond routerMapNetworks only the watched ones are there. Each
// replica keeps a map in its memory, so each one runs this.
type RouterMap struct {
	pool     *pgxpool.Pool
	topo     topology.Store
	log      *slog.Logger
	networks int             // at most
	shown    map[string]bool // the tenants with some on the map
}

// NewRouterMap builds it.
func NewRouterMap(pool *pgxpool.Pool, topo topology.Store, log *slog.Logger) *RouterMap {
	return &RouterMap{pool: pool, topo: topo, log: log, networks: routerMapNetworks, shown: map[string]bool{}}
}

// Run draws until ctx ends.
func (m *RouterMap) Run(ctx context.Context) error {
	ticker := time.NewTicker(routerMapEvery)
	defer ticker.Stop()
	for {
		if err := m.round(ctx); err != nil && ctx.Err() == nil {
			m.log.Warn("the routes of some tenants are missing on their map of networks", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (m *RouterMap) round(ctx context.Context) error {
	tenants, err := store.NewTenants(m.pool).List(ctx)
	if err != nil {
		return err
	}
	var failed error
	for _, tenant := range tenants {
		if tenant.Status != "active" {
			continue
		}
		if err := m.draw(ctx, tenant.ID); err != nil {
			failed = errors.Join(failed, fmt.Errorf("tenant %s: %w", tenant.ID, err))
		}
	}
	return failed
}

func (m *RouterMap) draw(ctx context.Context, tenant string) error {
	var known []store.BGPOriginated
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), m.pool, func(ctx context.Context, sc tenancy.Scope) (err error) {
		known, err = (store.BGPRouters{}).OnMap(ctx, sc, m.networks)
		return err
	})
	if err != nil || len(known) == 0 && !m.shown[tenant] {
		return err
	}
	graph, err := m.topo.ForTenant(tenant)
	if err != nil {
		return err
	}
	routes := make([]topology.RoutingInput, len(known))
	for i, n := range known {
		routes[i] = topology.RoutingInput{Prefix: n.Prefix.String(), OriginASN: n.Origin}
	}
	graph.ReplaceRoutes(routes, time.Now().UTC())
	m.shown[tenant] = len(known) > 0
	return nil
}
