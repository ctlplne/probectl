// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"log/slog"
	"os"
	"time"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/publicdata"
)

func registerRPKIEnrichment(en *opendata.Enricher, cfg *config.Config, log *slog.Logger) {
	if cfg.FlowEnrichRPKIFile == "" {
		return
	}
	source, err := readRPKIFile(context.Background(), cfg)
	if err != nil {
		log.Error("RPKI validator export configured but unavailable", "error", err)
		en.RegisterUnavailable(&opendata.RPKIVRPs{}, err)
		return
	}
	en.Register(source)
	log.Info("complete local RPKI validator source enabled", "source", source.Descriptor().Name)
}

// The signed origins of the whole internet take about 1 GB while they are read. A server that may not use that much
// would be killed for it, again at each start.
const rpkiFileSmall = 8 << 20

func readRPKIFile(ctx context.Context, cfg *config.Config) (*opendata.RPKIVRPs, error) {
	if file, err := os.Stat(cfg.FlowEnrichRPKIFile); err == nil && file.Size() > rpkiFileSmall {
		if err := publicdata.RoomForFullTables(); err != nil {
			return nil, err
		}
	}
	return opendata.LoadRPKIVRPs(ctx, cfg.FlowEnrichRPKIFile, cfg.FlowEnrichRPKIMaxAge, int64(cfg.FlowEnrichRPKIMemoryBytes), int64(cfg.FlowEnrichRPKIWorkUnits), time.Now())
}

// FollowRPKIFile reads the export of the operator's own validator again whenever it has changed. The validator writes a
// new one many times a day, and a list is too old after hours. A file that cannot be read leaves the last list in use
// until then.
func FollowRPKIFile(ctx context.Context, every time.Duration, en *opendata.Enricher, cfg *config.Config, log *slog.Logger) error {
	if cfg.FlowEnrichRPKIFile == "" {
		return nil
	}
	var seen os.FileInfo // none at first: the file may have changed since BuildEnrichment read it
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		file, err := os.Stat(cfg.FlowEnrichRPKIFile)
		if err != nil || seen != nil && os.SameFile(file, seen) && file.Size() == seen.Size() && file.ModTime().Equal(seen.ModTime()) {
			continue
		}
		seen = file
		list, err := readRPKIFile(ctx, cfg)
		if err != nil {
			log.Warn("the new RPKI validator export could not be read; the last one stays until it is too old", "error", err)
			continue
		}
		en.UseRPKI(list)
		log.Info("RPKI validator export read again", "origins", list.Records())
	}
}
