// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/store/chmigrate"
)

// A flow that is delivered again has the key of the copy already stored, but
// not always its labels: the service catalog may have changed since, or not be
// loaded yet. ClickHouse keeps the row with the highest first_write, and the
// writer counts down, so the first copy wins. Rows stored before the column
// existed read as the highest value of all.
const firstWriteColumn = "first_write UInt64 DEFAULT 18446744073709551615"

var partitionIDRe = regexp.MustCompile(`^[0-9A-Za-z_-]{1,128}$`)

func firstWrite(now time.Time) uint64 { return math.MaxUint64 - uint64(now.UnixNano()) }

func firstWriteMigration(raw, rollup, oldView string) chmigrate.Migration {
	columns, selection := serviceRollupSelect(raw)
	columns, selection = columns+",first_write", strings.TrimSuffix(selection, " FROM "+raw)+",first_write FROM "+raw
	tables := []firstWriteTable{
		{raw, "PARTITION BY (tenant_id, toYYYYMMDD(ts)) ORDER BY (tenant_id, ts, exporter, src_addr, dst_addr, src_port, dst_port, protocol, row_id)"},
		{rollup, "PARTITION BY (tenant_id, toYYYYMMDD(bucket)) ORDER BY (tenant_id, bucket, protocol, exporter, src_addr, dst_addr, transport, row_id)"},
	}
	return chmigrate.Migration{Version: 12, Name: "flow_first_write_wins", Statements: []string{
		"ALTER TABLE " + raw + " ADD COLUMN IF NOT EXISTS " + firstWriteColumn,
		"ALTER TABLE " + rollup + " ADD COLUMN IF NOT EXISTS " + firstWriteColumn,
	}, Finish: func(ctx context.Context, db chmigrate.Exec) error {
		return keepFirstWrites(ctx, db, tables, oldView+"_v10",
			"CREATE MATERIALIZED VIEW IF NOT EXISTS "+oldView+"_v12 TO "+rollup+" AS "+selection,
			"INSERT INTO "+rollup+" ("+columns+") "+selection)
	}, Destructive: true, Justification: "an engine cannot be altered, so each table is replaced by one that differs only in its engine; every partition is then moved into it, which copies nothing and loses nothing, and the old table is dropped once it is empty"}
}

type firstWriteTable struct{ name, layout string }

// keepFirstWrites gives both flow tables the engine that keeps the first copy.
// Until the partitions have moved, reads see only the flows that arrived since.
// Every step can be repeated, so a run that stops anywhere is finished by the
// next one.
func keepFirstWrites(ctx context.Context, db chmigrate.Exec, tables []firstWriteTable, dropView, createView, fillRollup string) error {
	exec := func(sql string) error { return db.Exec(ctx, sql, nil) }
	for _, t := range tables {
		engine, err := tableEngine(ctx, db, t.name)
		if err != nil {
			return err
		}
		if engine == "" {
			return fmt.Errorf("flowstore: %s is missing", t.name)
		}
		if strings.Contains(engine, "ReplacingMergeTree(first_write)") {
			continue
		}
		for _, sql := range []string{
			"CREATE TABLE IF NOT EXISTS " + t.name + "_first AS " + t.name + " ENGINE = ReplacingMergeTree(first_write) " + t.layout,
			"RENAME TABLE " + t.name + " TO " + t.name + "_last, " + t.name + "_first TO " + t.name,
		} {
			if err := exec(sql); err != nil {
				return err
			}
		}
	}
	// The new view first, so that no flow is without its hourly row.
	for _, sql := range []string{createView, "DROP TABLE IF EXISTS " + dropView} {
		if err := exec(sql); err != nil {
			return err
		}
	}
	if engine, err := tableEngine(ctx, db, tables[0].name+"_last"); err != nil {
		return err
	} else if engine != "" {
		// The raw table holds only what arrived since the renames.
		if err := exec(fillRollup); err != nil {
			return err
		}
	}
	for i := len(tables) - 1; i >= 0; i-- { // the raw table last: it marks the work as unfinished
		if err := moveParts(ctx, db, tables[i].name+"_last", tables[i].name); err != nil {
			return fmt.Errorf("flowstore: move the stored flows into %s: %w", tables[i].name, err)
		}
	}
	return nil
}

// moveParts moves every partition of from to to, and drops from when it is
// empty.
func moveParts(ctx context.Context, db chmigrate.Exec, from, to string) error {
	engine, err := tableEngine(ctx, db, from)
	if err != nil || engine == "" {
		return err
	}
	where, params := tableIs(from)
	for range 100 { // a write that was under way at the rename may still land
		rows, err := db.Query(ctx, "SELECT DISTINCT partition_id FROM system.parts WHERE active AND "+strings.Replace(where, "name", "table", 1), params)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return db.Exec(ctx, "DROP TABLE IF EXISTS "+from, nil)
		}
		for _, row := range rows {
			id, _ := row["partition_id"].(string)
			if !partitionIDRe.MatchString(id) {
				return fmt.Errorf("unexpected partition id %q", id)
			}
			if err := db.Exec(ctx, "ALTER TABLE "+from+" MOVE PARTITION ID '"+id+"' TO TABLE "+to, nil); err != nil {
				return err
			}
		}
	}
	return errors.New("the old table keeps receiving rows")
}

// tableEngine returns a table's engine clause, or "" when it does not exist.
func tableEngine(ctx context.Context, db chmigrate.Exec, table string) (string, error) {
	where, params := tableIs(table)
	rows, err := db.Query(ctx, "SELECT engine_full FROM system.tables WHERE "+where, params)
	if err != nil || len(rows) == 0 {
		return "", err
	}
	engine, _ := rows[0]["engine_full"].(string)
	return engine, nil
}

func tableIs(table string) (where string, params chmigrate.Params) {
	if db, name, ok := strings.Cut(table, "."); ok {
		return "database = {db:String} AND name = {name:String}", chmigrate.Params{"db": db, "name": name}
	}
	return "database = currentDatabase() AND name = {name:String}", chmigrate.Params{"name": table}
}
