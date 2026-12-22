// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/store/chmigrate"
	"github.com/ctlplne/probectl/internal/store/ebpfstore"
	"github.com/ctlplne/probectl/internal/store/endpointstore"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/store/otelstore"
	"github.com/ctlplne/probectl/internal/store/pathstore"
)

// liveCHMigrations is the LIVE migration set of every ClickHouse telemetry
// store — the same lists the stores apply at boot. The gate runs over THESE so
// a destructive change to any of flow/eBPF/endpoint/OTLP/path reddens the build
// (SCHEMA-001 — these stores were previously outside the expand/contract gate).
func liveCHMigrations() map[string][]chmigrate.Migration {
	return map[string][]chmigrate.Migration{
		"flowstore":     flowstore.CHMigrations(),
		"ebpfstore":     ebpfstore.CHMigrations(),
		"endpointstore": endpointstore.CHMigrations(),
		"otelstore":     otelstore.CHMigrations(),
		"pathstore":     pathstore.CHMigrations(),
	}
}

// TestClickHouseMigrationGate is the SCHEMA-001 migration-gate for the
// ClickHouse stores: every store's shipped chMigrations() must pass the
// destructive-DDL check. The known data-preserving rebuilds (flow/otel) and the
// re-discoverable-cache discard (path) carry the typed Destructive+Justification
// annotation and so pass; any UNannotated DROP/RENAME on a telemetry store fails.
func TestClickHouseMigrationGate(t *testing.T) {
	v := chmigrate.CheckAll(liveCHMigrations())
	if len(v) > 0 {
		var b strings.Builder
		for _, x := range v {
			b.WriteString("\n  " + x.String())
		}
		t.Fatalf("ClickHouse migrations break the destructive-DDL gate:%s", b.String())
	}
}

// goldenCHChecksums pins the Checksum() of every SHIPPED ClickHouse migration
// (SCHEMA-007). chmigrate enforces checksum-immutability only at APPLY time on a
// POPULATED ledger; a fresh-install edit to a shipped statement is caught by no
// integration test. This OFFLINE golden assertion fails the build the moment a
// shipped chMigrations() statement is edited — add a NEW version instead. When a
// version is legitimately added, append its entry here (the dump is in the test
// log on mismatch).
var goldenCHChecksums = map[string]string{
	"ebpfstore|1":     "aa012aac6d4d404946fdd39def7560d56b3943bfd8f0b191fc793519c04a80e9",
	"endpointstore|1": "14bad226cd7abbe76b40303d30ad3a4274267a5884b376fc6aa99b1ffbf95641",
	"flowstore|1":     "875071f5ce661cb0cd28321315d4eff9ea89081c1c5795165b4049bad28d27db",
	"flowstore|2":     "026b57e815a6cbcd0ee70cd6b000f339846573305cd75dc57de7735db2ea4855",
	"flowstore|3":     "8d57cd291e20bfb21ef07200fb5cbc71c7f6d92ba290d64a3d659158c3c62e76",
	"flowstore|4":     "87a0cdfcdbf2d0ac089cd2c16d3e8c13927460fb1c2c3c681b22a2862aaa56bc",
	"flowstore|5":     "4aedbcb820bf01d118d48006e6beb328506afbf183a1a77f1a7acc2d237a435c",
	"flowstore|6":     "2e6e5ed4e39790dcdd2172eecff4daa84feb4da643564b18bcaebfcc45d31b92",
	"flowstore|7":     "6f7e1a34f662397e26e31669e9652bff42d648d3368a731348f367c83590c000",
	"flowstore|8":     "ce0d7eb019528d8fa06f6f81931362cece0eda75f9659a562424f66ee524f03e",
	"flowstore|9":     "c57d7959d40bae9c843eb1950c849bda462437601e38ad8f541d112dd48f4ebd",
	"flowstore|10":    "b242adf78932175bc385465348d0d000f715513a65531a638f67851d580f5f63",
	"flowstore|11":    "0be435d0d07ab3f8fc89cc083f97175e2949d5b2cb4f273e8405c475bf3c1302",
	"flowstore|12":    "81d1afbf78803243bbf8df4e1afdcaf09ed5da62e24cdb8d6607db5a13719a88",
	"otelstore|1":     "386721d17bf79ac6ddd91eb798f920fdf28ce4d0c80919a44055a3922569acd0",
	"otelstore|2":     "c7eddbb7f304453dfe47a5f53398d2346da81d190cf892732780ece08ff28a67",
	"otelstore|3":     "9cdad861266ec8b5c35dbb01a59bb03f90a4573e68097fbd41ef207edda4b985",
	"pathstore|1":     "487d228b1b871ef223a377bb47e8621a61e56e8f2f9ef3469490c66061ff8b42",
	"pathstore|2":     "53f0f1079adfc037e3e481d3397a523a2e8049c79be9fbef87b7edcff964a76f",
	"pathstore|3":     "279b7a534d9247afe2a82e9ae49182158d656f44dceac628861e034cfaa54f41",
	"pathstore|4":     "53d75239b37cfb8d6a3147e04a1e1c61903be1469febb93bb0bcd2863d4a1abb",
	"pathstore|5":     "83e3877ba5738301e0981b6efcd5bd1bbf87897fd548122e4bf7a4b655d4db8e",
	"pathstore|6":     "1d08af91bededb5171c9bd89326acc86d4c767edb8796344f3729a57c32753ed",
	"pathstore|7":     "a794c4359912df81409c12b81b14904321f801f60beaa20fc83e4337e7cf5d92",
	"pathstore|8":     "78f36111890dbbad14396ce9338e8f715e6c69f48af8d834a72c64e5ef16af47",
	"pathstore|9":     "978eef5ec3def94282828e90762586f7587468400f4a91c4da21be238a2f019a",
	"pathstore|10":    "463e122d921f3512427af3d86cdbd0455f3ae3e3e06715895ad7f3e917738f43",
	"pathstore|11":    "209b27aacf9a4fe1c2383cf7443085a569b6bc69e1aefb439042cf78b6f318f2",
}

// TestClickHouseMigrationChecksumsAreImmutable: SCHEMA-007. Editing any shipped
// statement changes its Checksum() and reddens this OFFLINE test — closing the
// fresh-install edit gap that the apply-time drift check (populated ledger only)
// leaves open.
func TestClickHouseMigrationChecksumsAreImmutable(t *testing.T) {
	got := map[string]string{}
	for comp, ms := range liveCHMigrations() {
		for _, m := range ms {
			got[comp+"|"+strconv.Itoa(m.Version)] = chmigrate.Checksum(m)
		}
	}
	if len(got) != len(goldenCHChecksums) {
		t.Fatalf("migration count changed: got %d, golden %d — update goldenCHChecksums (dump: %v)", len(got), len(goldenCHChecksums), got)
	}
	for key, want := range goldenCHChecksums {
		if g, ok := got[key]; !ok {
			t.Errorf("shipped migration %s is missing (renumbered/removed?) — shipped versions are immutable", key)
		} else if g != want {
			t.Errorf("migration %s checksum drift: golden %s, code %s — DO NOT edit a shipped migration; add a new version", key, want, g)
		}
	}
}

// TestClickHouseMigrationGateCatchesInjectedDestructive proves the gate is not
// vacuous: injecting an UNannotated DROP TABLE into a store's live list (as a
// future bad migration would) must be flagged. This is the acceptance test —
// "add a destructive statement to a store's chMigrations() and confirm the gate
// fails" — exercised against the real list rather than a synthetic one.
func TestClickHouseMigrationGateCatchesInjectedDestructive(t *testing.T) {
	sets := liveCHMigrations()
	flows := sets["flowstore"]
	// Append a hypothetical bad v99 that DROPs a telemetry table with no annotation.
	flows = append(flows, chmigrate.Migration{
		Version: 99, Name: "drop_flows_oops",
		Statements: []string{"DROP TABLE probectl_flows"},
	})
	sets["flowstore"] = flows

	v := chmigrate.CheckAll(sets)
	if len(v) == 0 {
		t.Fatal("gate must flag an unannotated DROP TABLE injected into flowstore's migrations")
	}
	found := false
	for _, x := range v {
		if x.Component == "flowstore" && x.Version == 99 {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected the injected flowstore v99 DROP to be flagged, got %v", v)
	}
}
