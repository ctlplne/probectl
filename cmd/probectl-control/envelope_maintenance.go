// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

type envelopeMaintenanceConfig struct {
	databaseURL string
	password    string
}

func loadEnvelopeMaintenanceConfig(getenv func(string) string) (envelopeMaintenanceConfig, error) {
	c := envelopeMaintenanceConfig{
		databaseURL: strings.TrimSpace(getenv("PROBECTL_ENVELOPE_MAINTENANCE_DATABASE_URL")),
		password:    getenv("PROBECTL_ENVELOPE_MAINTENANCE_PASSWORD"),
	}
	if c.databaseURL == "" || c.password == "" {
		return c, errors.New("envelope rewrap requires a separate maintenance database URL and password")
	}
	u, err := url.Parse(c.databaseURL)
	if err != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" ||
		u.Hostname() == "" || u.User == nil || u.User.Username() != "probectl_envelope_maintenance" {
		return c, errors.New("envelope maintenance URL must name the dedicated PostgreSQL login and host")
	}
	if _, embedded := u.User.Password(); embedded || u.Query().Has("password") || u.Fragment != "" {
		return c, errors.New("envelope maintenance URL must not contain a password or fragment")
	}
	if u.Query().Has("host") || u.Query().Has("user") {
		return c, errors.New("envelope maintenance URL must not override its checked host or login")
	}
	if u.Query().Get("sslmode") != "verify-full" {
		return c, errors.New("envelope maintenance database URL requires sslmode=verify-full")
	}
	return c, nil
}

func openEnvelopeMaintenancePool(ctx context.Context, c envelopeMaintenanceConfig) (*pgxpool.Pool, error) {
	parsed, err := pgxpool.ParseConfig(c.databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse envelope maintenance database URL: %w", err)
	}
	parsed.ConnConfig.Password = c.password
	parsed.MaxConns = 2
	pool, err := pgxpool.NewWithConfig(ctx, parsed)
	if err != nil {
		return nil, fmt.Errorf("open envelope maintenance database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping envelope maintenance database: %w", err)
	}
	return pool, nil
}
