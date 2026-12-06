// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build !probectl_core

package main

import (
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/crypto"
)

func TestOnlineKeyPoolRequiresSeparateVerifiedCredential(t *testing.T) {
	ca, err := crypto.GenerateCA("online-key-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caPath := t.TempDir() + "/ca.pem"
	if err := os.WriteFile(caPath, ca.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	trust := url.QueryEscape(caPath)
	base := config.Config{
		DatabaseURL:         "postgres://probectl_runtime:request-secret@db:5432/probectl?sslmode=verify-full&sslrootcert=" + trust,
		KeyDatabaseURL:      "postgres://probectl_key_online_login@db:5432/probectl?sslmode=verify-full&sslrootcert=" + trust,
		KeyDatabasePassword: "online-key-secret",
	}
	for _, tc := range []struct {
		name, url, password, reason string
	}{
		{"missing URL", "", base.KeyDatabasePassword, "require"},
		{"missing password", base.KeyDatabaseURL, "", "require"},
		{"request login", "postgres://probectl_runtime@db:5432/probectl?sslmode=verify-full&sslrootcert=" + trust, base.KeyDatabasePassword, "dedicated"},
		{"embedded password", "postgres://probectl_key_online_login:leak@db:5432/probectl?sslmode=verify-full&sslrootcert=" + trust, base.KeyDatabasePassword, "embedded"},
		{"query password", base.KeyDatabaseURL + "&password=leak", base.KeyDatabasePassword, "override"},
		{"duplicate transport", base.KeyDatabaseURL + "&sslmode=disable", base.KeyDatabasePassword, "one sslmode"},
		{"host override", base.KeyDatabaseURL + "&host=other", base.KeyDatabasePassword, "override"},
		{"plain transport", "postgres://probectl_key_online_login@db:5432/probectl?sslmode=disable", base.KeyDatabasePassword, "verify-full"},
		{"missing CA", "postgres://probectl_key_online_login@db:5432/probectl?sslmode=verify-full", base.KeyDatabasePassword, "sslrootcert"},
		{"wrong database", "postgres://probectl_key_online_login@db:5432/other?sslmode=verify-full&sslrootcert=" + trust, base.KeyDatabasePassword, "writer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.KeyDatabaseURL, cfg.KeyDatabasePassword = tc.url, tc.password
			_, err := parseOnlineKeyPoolConfig(&cfg)
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("error = %v, want %s", err, tc.reason)
			}
		})
	}
	parsed, err := parseOnlineKeyPoolConfig(&base)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ConnConfig.User != onlineKeyLogin || parsed.ConnConfig.Password != base.KeyDatabasePassword {
		t.Fatal("online key pool did not bind its dedicated credential")
	}
}
