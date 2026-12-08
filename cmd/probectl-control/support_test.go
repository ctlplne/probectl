// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/support"
)

func TestOfflineSupportBundleMarksTopologyUnavailable(t *testing.T) {
	t.Setenv("PROBECTL_DATABASE_URL", "postgres://probectl:test-only@127.0.0.1:1/probectl?sslmode=disable")
	t.Setenv("PROBECTL_SESSION_HMAC_KEY", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	path := t.TempDir() + "/support.tar.gz"
	if err := supportBundle([]string{"-o", path}); err != nil {
		t.Fatalf("offline support bundle: %v", err)
	}
	archive, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	files, err := support.ReadBundle(archive)
	if err != nil {
		t.Fatal(err)
	}
	var topology support.TopologySummary
	if err := json.Unmarshal(files["topology-summary.json"], &topology); err != nil {
		t.Fatal(err)
	}
	if !topology.Partial || len(topology.Errors) != 1 || topology.Errors[0] != "offline_topology_unavailable" {
		t.Fatalf("offline topology is indistinguishable from observed zero counts: %+v", topology)
	}
}

func TestOfflineSupportRedactsDatabaseQueryCredentials(t *testing.T) {
	const writerQueryPassword = "offline_writer_query_password_7654"
	const writerSSLPassword = "offline_writer_ssl_password_7654"
	const readerQueryPassword = "offline_reader_query_password_7654"
	const readerSSLPassword = "offline_reader_ssl_password_7654"
	cfg := &config.Config{
		DatabaseURL:        "postgres://writer@db:5432/probectl?sslmode=require&password=" + writerQueryPassword + "&sslpassword=" + writerSSLPassword + "&application_name=offline-control",
		DatabaseReadURL:    "postgres://reader@read-db:5432/probectl?sslmode=verify-full&password=" + readerQueryPassword + "&sslpassword=" + readerSSLPassword + "&application_name=offline-reader",
		WormSigningKey:     "worm-signing-secret-7654",
		MetricsScrapeToken: "metrics-scrape-secret-7654",
		OTLPExportTenantEndpoints: map[string]config.OTLPExportTarget{
			"tenant-a": {Token: "tenant-export-secret-7654"},
		},
	}
	secrets := offlineSecrets(cfg)
	joinedSecrets := strings.Join(secrets, "\n")
	for _, secret := range []string{writerQueryPassword, writerSSLPassword, readerQueryPassword, readerSSLPassword,
		"worm-signing-secret-7654", "metrics-scrape-secret-7654", "tenant-export-secret-7654"} {
		if !strings.Contains(joinedSecrets, secret) {
			t.Fatalf("database query credential missing from offline defense-in-depth scrub list")
		}
	}

	var bundle bytes.Buffer
	if _, err := support.Generate(&bundle, support.Sources{
		ConfigRedacted: cfg.Redacted(),
		Notes:          []string{"scrub check " + writerQueryPassword + " " + readerSSLPassword + " worm-signing-secret-7654 metrics-scrape-secret-7654 tenant-export-secret-7654"},
		RedactValues:   secrets,
	}); err != nil {
		t.Fatal(err)
	}
	files, err := support.ReadBundle(bytes.NewReader(bundle.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	all := bytes.Buffer{}
	for _, body := range files {
		all.Write(body)
	}
	for _, secret := range []string{writerQueryPassword, writerSSLPassword, readerQueryPassword, readerSSLPassword,
		"worm-signing-secret-7654", "metrics-scrape-secret-7654", "tenant-export-secret-7654"} {
		if bytes.Contains(all.Bytes(), []byte(secret)) {
			t.Fatalf("database query credential leaked into offline support bundle")
		}
	}

	var redacted map[string]any
	if err := json.Unmarshal(files["config-redacted.json"], &redacted); err != nil {
		t.Fatal(err)
	}
	for key, metadata := range map[string][]string{
		"database_url":      {"sslmode=require", "application_name=offline-control"},
		"database_read_url": {"sslmode=verify-full", "application_name=offline-reader"},
	} {
		dsn, _ := redacted[key].(string)
		if !strings.Contains(dsn, "xxxxx") {
			t.Fatalf("%s did not contain a redaction marker: %q", key, dsn)
		}
		for _, want := range metadata {
			if !strings.Contains(dsn, want) {
				t.Fatalf("%s lost non-secret metadata %q: %q", key, want, dsn)
			}
		}
	}
}

func TestSupportBundleDatabaseCredentialsStayRedactedForInvalidKeywordDSN(t *testing.T) {
	const (
		writerPassword = "bundle_keyword_writer_secret_4321"
		readerPassword = "bundle keyword reader secret 4321"
	)
	cfg := &config.Config{
		DatabaseURL: "host=db user=writer password=" + writerPassword + " dbname=probectl",
		DatabaseReadURL: "host=read-db user=reader password='" + readerPassword +
			"' dbname=probectl",
	}

	var bundle bytes.Buffer
	if _, err := support.Generate(&bundle, support.Sources{
		ConfigRedacted: cfg.Redacted(),
		RedactValues:   offlineSecrets(cfg),
	}); err != nil {
		t.Fatal(err)
	}
	files, err := support.ReadBundle(bytes.NewReader(bundle.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		for _, secret := range []string{writerPassword, readerPassword} {
			if bytes.Contains(body, []byte(secret)) {
				t.Fatalf("keyword/value database credential leaked into support file %s", name)
			}
		}
	}
}
