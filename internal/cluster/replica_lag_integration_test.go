// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package cluster_test

import (
	"context"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/cluster"
)

// Replica lag is the time a standby is behind, not the time since anybody wrote.
// It used to grow for as long as the primary was quiet, which fired the shipped
// ProbectlReplicaLagHigh alert on every idle deployment with a replica.
func TestReplicaLagIsZeroOnAnIdleCaughtUpStandby(t *testing.T) {
	lab := newPGLab(t, strconv.FormatInt(time.Now().UnixNano(), 36))
	primary := lab.startPrimary("primary")
	standby := lab.startStandby("standby", primary)
	// The control plane reads its replica as an ordinary role.
	primary.psql("postgres", `CREATE ROLE watcher LOGIN PASSWORD 'placeholder'`)
	primary.psql("postgres", `CREATE TABLE lag_probe (i int)`)
	primary.psql("postgres", `CREATE TABLE cluster_state (id bool, writer_epoch bigint, writer_region text)`)
	primary.psql("postgres", `GRANT SELECT ON cluster_state TO watcher`)
	dsn := lab.verifiedDatabaseURL(standby.addr)
	dsn.User, dsn.Path = url.UserPassword("watcher", "placeholder"), "/postgres"

	pool, err := pgxpool.New(t.Context(), dsn.String())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	probe := func() float64 {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		got := cluster.NewPGProber(pool).Probe(ctx)
		if got.Err != nil || !got.InRecovery {
			t.Fatalf("probe of the standby = %+v", got)
		}
		return got.LagSeconds
	}

	time.Sleep(5 * time.Second)
	if lag := probe(); lag != 0 {
		t.Fatalf("an idle standby that has everything lags by %.1fs", lag)
	}
	standby.psql("postgres", `SELECT pg_wal_replay_pause()`)
	primary.psql("postgres", `INSERT INTO lag_probe SELECT generate_series(1,100)`)
	time.Sleep(3 * time.Second)
	if lag := probe(); lag < 3 {
		t.Fatalf("a standby that holds back writes lags by %.1fs, want the age of its last transaction", lag)
	}
	standby.psql("postgres", `SELECT pg_wal_replay_resume()`)
	time.Sleep(2 * time.Second)
	if lag := probe(); lag != 0 {
		t.Fatalf("a standby that caught up lags by %.1fs", lag)
	}
	// Nobody can say what a standby without a primary is missing.
	lab.docker(time.Minute, "stop", "--time", "1", primary.name)
	time.Sleep(3 * time.Second)
	if first := probe(); first <= 0 {
		t.Fatal("a standby that lost its primary reports no lag")
	}
}
