// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build !probectl_core

package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/config"
)

const onlineKeyLogin = "probectl_key_online_login"

// parseOnlineKeyPoolConfig keeps the dedicated password out of the URL and
// refuses a different database or unverifiable transport. The key pool always
// targets the writer: rotation and its audit event commit in one transaction.
func parseOnlineKeyPoolConfig(cfg *config.Config) (*pgxpool.Config, error) {
	if cfg == nil || cfg.KeyDatabaseURL == "" || cfg.KeyDatabasePassword == "" {
		return nil, errors.New("licensed per-tenant keys require PROBECTL_KEY_DATABASE_URL and PROBECTL_KEY_DATABASE_PASSWORD")
	}
	u, err := url.Parse(cfg.KeyDatabaseURL)
	if err != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" || u.Hostname() == "" || u.User == nil {
		return nil, errors.New("online key database URL must be a PostgreSQL URL with a host and dedicated user")
	}
	if u.User.Username() != onlineKeyLogin || u.User.String() != onlineKeyLogin {
		return nil, errors.New("online key database URL requires the dedicated login and no embedded password")
	}
	q := u.Query()
	for name, values := range q {
		if len(values) != 1 {
			return nil, fmt.Errorf("online key database URL requires one %s value", name)
		}
	}
	if q.Get("sslmode") != "verify-full" || q.Get("sslrootcert") == "" {
		return nil, errors.New("online key database URL requires sslmode=verify-full and sslrootcert")
	}
	for _, name := range []string{"password", "user", "host", "hostaddr", "service"} {
		if _, ok := q[name]; ok {
			return nil, fmt.Errorf("online key database URL rejects %s override", name)
		}
	}
	mainURL, err := url.Parse(cfg.DatabaseURL)
	if err != nil || mainURL.Host == "" ||
		!strings.EqualFold(mainURL.Host, u.Host) || mainURL.Path != u.Path {
		return nil, errors.New("online key database URL must target the request writer database")
	}
	parsed, err := pgxpool.ParseConfig(cfg.KeyDatabaseURL)
	if err != nil {
		return nil, errors.New("online key database URL is invalid")
	}
	parsed.ConnConfig.Password = cfg.KeyDatabasePassword
	parsed.MaxConns = 4
	return parsed, nil
}

func openOnlineKeyPool(ctx context.Context, cfg *config.Config, appPool *pgxpool.Pool) (*pgxpool.Pool, error) {
	parsed, err := parseOnlineKeyPoolConfig(cfg)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, parsed)
	if err != nil {
		return nil, errors.New("online key database pool cannot start")
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, errors.New("online key database connection failed")
	}
	if err := assertOnlineKeyPosture(ctx, pool, appPool); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

func assertOnlineKeyPosture(ctx context.Context, keyPool, appPool *pgxpool.Pool) error {
	var login string
	var keySet, keyInherit, appSet, appInherit, provider, rewrap, definer, pruner, super, bypass, raw bool
	err := keyPool.QueryRow(ctx, `SELECT session_user,
		pg_has_role(session_user, 'probectl_key_online', 'SET'),
		pg_has_role(session_user, 'probectl_key_online', 'USAGE'),
		pg_has_role(session_user, 'probectl_app', 'SET'),
		pg_has_role(session_user, 'probectl_app', 'USAGE'),
		pg_has_role(session_user, 'probectl_provider', 'MEMBER'),
		pg_has_role(session_user, 'probectl_key_rewrap', 'MEMBER'),
		pg_has_role(session_user, 'probectl_key_definer', 'MEMBER'),
		pg_has_role(session_user, 'probectl_audit_pruner', 'MEMBER'),
		r.rolsuper, r.rolbypassrls,
		has_table_privilege(current_user, 'public.tenant_keys', 'SELECT') OR
		has_table_privilege(current_user, 'public.tenant_keys', 'INSERT') OR
		has_table_privilege(current_user, 'public.tenant_keys', 'UPDATE') OR
		has_table_privilege(current_user, 'public.tenant_keys', 'DELETE')
		FROM pg_roles AS r WHERE r.rolname = session_user`).Scan(
		&login, &keySet, &keyInherit, &appSet, &appInherit,
		&provider, &rewrap, &definer, &pruner, &super, &bypass, &raw)
	if err != nil {
		return fmt.Errorf("inspect online key database login: %w", err)
	}
	if login != onlineKeyLogin || !keySet || keyInherit || !appSet || appInherit ||
		provider || rewrap || definer || pruner || super || bypass || raw {
		return errors.New("online key database login has an unsafe role or raw table grant")
	}
	var appCanSet, appRaw bool
	if err := appPool.QueryRow(ctx, `SELECT
		pg_has_role(session_user, 'probectl_key_online', 'SET'),
		has_table_privilege(session_user, 'public.tenant_keys', 'SELECT') OR
		has_table_privilege(session_user, 'public.tenant_keys', 'INSERT') OR
		has_table_privilege(session_user, 'public.tenant_keys', 'UPDATE') OR
		has_table_privilege(session_user, 'public.tenant_keys', 'DELETE')`).Scan(&appCanSet, &appRaw); err != nil {
		return fmt.Errorf("inspect request database key privilege: %w", err)
	}
	if appCanSet || appRaw {
		return errors.New("request database login can assume the online key role or access raw tenant keys")
	}
	return nil
}
