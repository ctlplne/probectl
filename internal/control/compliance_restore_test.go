// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/compliance"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/store/flowstore"
)

func complianceRestoreFlow(tenant, src, dst string, port uint16, at time.Time) flowstore.Row {
	row := costRestoreFlow(tenant, at, 1500)
	row.SrcAddr, row.DstAddr, row.DstPort = src, dst, port
	return row
}

// TestRestoreComplianceRebuildsFromTheTenantsOwnFlows (FX-48, F43): after a
// restart, one tenant's violation and coverage are rebuilt from its own stored
// flows only; another tenant's flows never reach it, and its own restore
// rebuilds only what it saw. Flows older than 30 days are not read.
func TestRestoreComplianceRebuildsFromTheTenantsOwnFlows(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	mem := flowstore.NewMemory()
	if err := mem.Insert(ctx, []flowstore.Row{
		complianceRestoreFlow(costRestoreRed, "10.20.1.5", "10.10.2.9", 443, now.Add(-2*time.Hour)),
		complianceRestoreFlow(costRestoreRed, "10.20.1.5", "10.10.2.9", 443, now.Add(-time.Hour)),
		complianceRestoreFlow(costRestoreRed, "10.20.1.6", "10.10.2.9", 22, now.Add(-40*24*time.Hour)), // past the lookback
		complianceRestoreFlow(costRestoreBlue, "10.10.2.9", "10.10.3.3", 443, now.Add(-time.Hour)),     // inside the CDE
	}); err != nil {
		t.Fatal(err)
	}
	engine := complianceTestEngine(t)
	srv := New(&config.Config{}, logging.New(io.Discard, "error", "json"), nil, nil, nil, nil).WithFlowStore(mem).WithCompliance(engine)
	if !srv.EnableComplianceRestore() {
		t.Fatal("restores were not enabled over a readable flow store")
	}
	if n, err := srv.RestoreCompliance(ctx, costRestoreRed); err != nil || n != 1 {
		t.Fatalf("restored %d conversations (%v), want 1", n, err)
	}
	red, coverage := engine.Snapshot(costRestoreRed)
	if len(red) != 1 || red[0].Verdict != compliance.VerdictViolation || red[0].Violations != 2 ||
		len(red[0].Samples) != 1 || red[0].Samples[0].Flows != 2 || coverage.Observations != 2 {
		t.Fatalf("red = %+v, coverage %+v; want the two stored violations only", red, coverage)
	}
	if blue := engine.Results(costRestoreBlue); blue[0].Verdict != compliance.VerdictNotObserved {
		t.Fatalf("CROSS-TENANT VERDICT: restoring red gave blue %+v", blue)
	}
	if n, err := srv.RestoreCompliance(ctx, costRestoreBlue); err != nil || n != 1 {
		t.Fatalf("blue restored %d (%v)", n, err)
	}
	blue, blueCoverage := engine.Snapshot(costRestoreBlue)
	if blue[0].Verdict != compliance.VerdictNotObserved || blueCoverage.Observations != 1 || blueCoverage.ZonesSeen != 1 {
		t.Fatalf("blue = %+v, coverage %+v; want its in-zone traffic as coverage only", blue, blueCoverage)
	}
}
