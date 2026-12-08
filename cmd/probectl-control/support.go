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
	"os"
	"time"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/govern"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/support"
	"github.com/ctlplne/probectl/internal/version"
)

// supportBundle is the offline `probectl-control support-bundle` command
// (S-EE4): collect triage-grade, secret-stripped diagnostics from this install
// without a running server — version, redacted config, a database health
// check, and runtime. The richer live bundle is served at
// GET /v1/diagnostics/bundle when the control plane is running.
func supportBundle(args []string) error {
	fs := flag.NewFlagSet("support-bundle", flag.ContinueOnError)
	out := fs.String("o", "", "output file (default: stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.LoadFromEnv()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	// A best-effort database health check (the offline bundle does not start
	// the server, so this is the one live signal).
	dbCheck := support.PingCheck("database", func(ctx context.Context) error {
		db, err := store.Open(ctx, cfg.DatabaseURL, 1, 0, 3*time.Second)
		if err != nil {
			return err
		}
		defer db.Close()
		c, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return db.Ping(c)
	})
	health := support.RunChecks(context.Background(), map[string]support.CheckFunc{"database": dbCheck}, time.Now)

	src := support.Sources{
		Version:        version.Get(),
		ConfigRedacted: cfg.Redacted(),
		Health:         health,
		SelfMetrics:    support.SelfSnapshot(time.Now()),
		Topology: support.TopologySummary{
			Partial: true,
			Errors:  []string{"offline_topology_unavailable"},
		},
		DeviceCollection: support.DeviceCollectionSummary{
			ContractVersion: "probectl.device-collection-outcomes/v1",
			Receipts:        []support.DeviceCollectionReceipt{},
		},
		FlowQuality: support.FlowQualitySummary{
			ContractVersion: "probectl.flow-ingest-quality/v1",
			Receipts:        []support.FlowQualityReceipt{},
		},
		L7Capture: support.L7CaptureSummary{
			ContractVersion: support.L7CaptureContractVersion, DeploymentProfile: cfg.DeploymentProfile,
			RedactionFloor: govern.EffectiveL7CaptureFloor("", cfg.DeploymentProfile == "regulated"),
			IngestStrips:   map[string]uint64{}, Agents: []support.L7CaptureAgent{},
		},
		Runtime:      support.CollectRuntime(time.Now()),
		Notes:        []string{"Generated offline by `probectl-control support-bundle` — for a live bundle (topology, self-metrics over time) use GET /v1/diagnostics/bundle."},
		RedactValues: offlineSecrets(cfg),
	}

	w := os.Stdout
	if *out != "" {
		// The bundle is redacted but still carries operational details. Create
		// it privately and refuse pre-existing paths (including symlinks), so a
		// shared-host user cannot read or redirect a predictable output file.
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	man, err := support.Generate(w, src)
	if err != nil {
		return err
	}
	if *out != "" {
		fmt.Fprintf(os.Stderr, "support bundle written to %s (%d files)\n", *out, len(man.Files))
	}
	return nil
}

// offlineSecrets shares the in-memory scrub inventory with the live bundle.
func offlineSecrets(c *config.Config) []string {
	return c.SupportBundleSecretValues()
}
