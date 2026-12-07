// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration && key_online_roles && !probectl_core

package main

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/store/migrate"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/migrations"
)

func TestOnlineKeySeparateLoginPosturePG(t *testing.T) {
	keyURL := os.Getenv("PROBECTL_KEY_TEST_DATABASE_URL")
	appURL := os.Getenv("PROBECTL_KEY_TEST_APP_DATABASE_URL")
	keyPassword := os.Getenv("PROBECTL_KEY_TEST_DATABASE_PASSWORD")
	appPassword := os.Getenv("PROBECTL_KEY_TEST_APP_DATABASE_PASSWORD")
	if keyURL == "" || appURL == "" || keyPassword == "" || appPassword == "" {
		testsupport.SkipOrFatal(t, "online key and request test login URLs/passwords are required")
	}
	ctx := context.Background()
	owner, err := pgxpool.New(ctx, testsupport.PostgresDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if _, err := migrate.New(migrations.FS, nil).Apply(ctx, owner); err != nil {
		t.Fatal(err)
	}
	open := func(rawURL, password string) *pgxpool.Pool {
		t.Helper()
		cfg, err := pgxpool.ParseConfig(rawURL)
		if err != nil {
			t.Fatal(err)
		}
		cfg.ConnConfig.Password = password
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return pool
	}
	keyPool := open(keyURL, keyPassword)
	defer keyPool.Close()
	appPool := open(appURL, appPassword)
	defer appPool.Close()
	if err := assertOnlineKeyPosture(ctx, keyPool, appPool); err != nil {
		t.Fatal(err)
	}
}
