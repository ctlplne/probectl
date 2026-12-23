// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"log/slog"
	"time"
)

const (
	metricsStoreWaitLimit = 2 * time.Minute
	metricsStoreWaitPause = 500 * time.Millisecond
)

// awaitMetricsStore holds a consumer back while the metrics store is still
// starting, as when a whole host restarts at once. The bus keeps what arrives
// meanwhile. Consuming it would fail every write and park the measurements on
// the dead-letter topic, where someone has to replay them. After the limit the
// consumer starts anyway and dead-letters as it always has. A nil probe means
// the store is in this process and has nothing to wait for.
func awaitMetricsStore(ctx context.Context, log *slog.Logger, lane string, probe func(context.Context) error, limit, pause time.Duration) {
	if probe == nil || probe(ctx) == nil || ctx.Err() != nil {
		return
	}
	log.Info("waiting for the metrics store before taking measurements", "lane", lane, "limit", limit.String())
	started := time.Now() // real-time: how long this process has waited
	tick := time.NewTicker(pause)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		err := probe(ctx)
		if err == nil {
			log.Info("the metrics store answers; taking measurements", "lane", lane, "waited", time.Since(started).Round(time.Millisecond).String())
			return
		}
		if time.Since(started) >= limit {
			log.Warn("the metrics store still does not answer; taking measurements anyway, and those it refuses go to the dead-letter topic",
				"lane", lane, "waited", limit.String(), "error", err.Error())
			return
		}
	}
}
