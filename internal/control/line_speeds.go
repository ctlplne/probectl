// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// LineSpeeds is what tenants said that their lines let through (the speed of a priced line). It asks the
// database once a minute for each tenant.
type LineSpeeds struct {
	pool *pgxpool.Pool
	log  *slog.Logger
	mu   sync.Mutex
	said map[string]lineSpeedsSaid
}

type lineSpeedsSaid struct {
	speeds map[lineOf]float64
	at     time.Time
}

// lineOf is an interface by its name, or by its index where the device gives no name.
type lineOf struct{ device, interfaceName string }

func newLineOf(device, ifName, ifIndex string) lineOf {
	return lineOf{device, cmp.Or(ifName, "#"+ifIndex)}
}

const lineSpeedsFor = time.Minute

// NewLineSpeeds reads them from the database.
func NewLineSpeeds(pool *pgxpool.Pool, log *slog.Logger) *LineSpeeds {
	return &LineSpeeds{pool: pool, log: log, said: map[string]lineSpeedsSaid{}}
}

// SpeedOf is the speed of the line at an interface in Mbps, or 0 when nobody said one.
func (l *LineSpeeds) SpeedOf(ctx context.Context, tenant, device, ifName, ifIndex string) float64 {
	return l.of(ctx, tenant)[newLineOf(device, ifName, ifIndex)]
}

func (l *LineSpeeds) of(ctx context.Context, tenant string) map[lineOf]float64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	said, ok := l.said[tenant]
	if ok && time.Since(said.at) < lineSpeedsFor {
		return said.speeds
	}
	speeds, err := lineSpeedsOf(ctx, l.pool, tenant)
	if err != nil {
		l.log.Warn("the speeds of the lines could not be read; the last ones stay", "tenant_id", tenant, "error", err.Error())
		speeds = said.speeds
	}
	l.said[tenant] = lineSpeedsSaid{speeds, time.Now()}
	return speeds
}

func lineSpeedsOf(ctx context.Context, pool *pgxpool.Pool, tenant string) (map[lineOf]float64, error) {
	speeds := map[lineOf]float64{}
	return speeds, tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), pool, func(ctx context.Context, sc tenancy.Scope) error {
		links, err := (store.CostLinks{}).List(ctx, sc)
		for _, link := range links {
			if link.SpeedMbps > 0 {
				speeds[newLineOf(link.Device, link.IfName, link.IfIndex)] = link.SpeedMbps
			}
		}
		return err
	})
}

// byLineSpeed works out the busy hours of the lines whose speed somebody said from what they carried. The share that
// was stored before that is one of the port, and a forecast over both would see a jump.
func (s *Server) byLineSpeed(ctx context.Context, tenant string, history []promapi.ResultSeries, daily func(metric string) ([]promapi.ResultSeries, error)) ([]promapi.ResultSeries, error) {
	if s.pool == nil || len(history) == 0 {
		return history, nil
	}
	speeds, err := lineSpeedsOf(ctx, s.pool, tenant)
	if err != nil || len(speeds) == 0 {
		return history, err
	}
	rates := map[lineOf]map[int64]float64{} // the busier direction of each day
	for _, direction := range []string{"in", "out"} {
		carried, err := daily(deviceMetricPrefix + "if_" + direction + "_bits_per_second")
		if err != nil {
			return nil, err
		}
		for _, series := range carried {
			line := newLineOf(series.Labels["device"], series.Labels["if_name"], series.Labels["if_index"])
			if speeds[line] == 0 {
				continue
			}
			if rates[line] == nil {
				rates[line] = map[int64]float64{}
			}
			for _, p := range series.Points {
				rates[line][p.TimeMillis] = max(rates[line][p.TimeMillis], p.Value)
			}
		}
	}
	for i := range history {
		line := newLineOf(history[i].Labels["device"], history[i].Labels["if_name"], history[i].Labels["if_index"])
		speed := speeds[line]
		if speed == 0 {
			continue
		}
		points := make([]promapi.Point, 0, len(history[i].Points))
		for _, p := range history[i].Points {
			if rate, ok := rates[line][p.TimeMillis]; ok {
				p.Value = rate / (speed * 1e6) * 100
				points = append(points, p)
			}
		}
		history[i].Points = points
	}
	return history, nil
}
