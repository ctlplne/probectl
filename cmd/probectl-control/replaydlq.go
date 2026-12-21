// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"time"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/store"
)

// runReplayDeadLetter is the `probectl-control replay-deadletter` subcommand
// (ARCH-001): drain a probectl.deadletter.* topic and re-ingest each parked
// record onto its source topic, so a store outage that outlived the retry
// budget is recoverable by the product itself — no ad-hoc operator tooling.
//
//	probectl-control replay-deadletter --topic probectl.deadletter.results [--group recovery-group] [--max-rate N] [--max N] [--idle 5s]
//
// It uses the SAME bus the control plane uses (so it publishes to the live
// source topics), including each residency plane's brokers when
// PROBECTL_DATAPLANE_BUS_BROKERS is set. The original tenant key + payload are preserved verbatim; a
// replayed record re-enters the normal ingest path and is deduped downstream.
func runReplayDeadLetter(cfg *config.Config, db *store.DB, log *slog.Logger, args []string) error {
	replayCfg, err := parseReplayDeadLetterConfig(args)
	if err != nil {
		return err
	}
	if replayCfg.DLQTopic == bus.DeadLetterResultsTopic && (db == nil || db.Pool() == nil) {
		return fmt.Errorf("replay-deadletter: database unavailable for tenant re-verification")
	}

	b, err := bus.New(cfg.BusMode, cfg.BusBrokers, cfg.BusSecurity())
	if err != nil {
		return fmt.Errorf("replay-deadletter: bus: %w", err)
	}
	if cfg.DataPlaneBusBrokers != "" {
		// FX-48 (F34): a pinned tenant's dead letters and its lane are on its
		// plane's brokers, and are replayed there.
		b = bus.Routed(b)
	}
	defer b.Close()

	replayer := pipeline.NewDeadLetterReplayer(b, log)
	// The legacy shared results DLQ replays into the TRUSTED network lane, so
	// its records are re-verified against the agents registry (S-f02d4e59);
	// the replayer fails closed on that topic without a binding.
	if replayCfg.DLQTopic == bus.DeadLetterResultsTopic {
		replayer.WithBinding(pipeline.NewRegistryBinding(db.Pool()))
	}

	res, err := replayer.Replay(context.Background(), replayCfg)
	if err != nil {
		return err
	}
	fmt.Printf("replayed %d record(s) from %s to %s (%d refused re-verification)\n",
		res.Replayed, res.DLQTopic, res.SourceTopic, res.Refused)
	return nil
}

func parseReplayDeadLetterConfig(args []string) (pipeline.ReplayConfig, error) {
	fs := flag.NewFlagSet("replay-deadletter", flag.ContinueOnError)
	topic := fs.String("topic", "", "dead-letter topic to drain (e.g. probectl.deadletter.results)")
	group := fs.String("group", "", "consumer group (default: probectl-control-dlq-replay; use a fresh group to recover retained, already-committed records)")
	maxRate := fs.Float64("max-rate", 0, "max records/sec to re-publish (0 = unthrottled)")
	maxRecords := fs.Int("max", 0, "stop after N records (0 = drain until idle)")
	idle := fs.Duration("idle", 5*time.Second, "stop after this long with no new record")
	if err := fs.Parse(args); err != nil {
		return pipeline.ReplayConfig{}, err
	}
	if *topic == "" {
		return pipeline.ReplayConfig{}, fmt.Errorf("replay-deadletter: --topic is required (one of %v)", pipeline.ReplayableTopics())
	}
	if _, ok := pipeline.SourceTopicFor(*topic); !ok {
		return pipeline.ReplayConfig{}, fmt.Errorf("replay-deadletter: %q is not a known dead-letter topic (want one of %v)", *topic, pipeline.ReplayableTopics())
	}
	return pipeline.ReplayConfig{
		DLQTopic:    *topic,
		Group:       *group,
		MaxRecords:  *maxRecords,
		MaxPerSec:   *maxRate,
		IdleTimeout: *idle,
	}, nil
}
