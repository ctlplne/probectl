// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// TestAIModelCAFileFailsClosed pins the private-CA knob for the AI model
// endpoint: a valid PEM bundle loads, while a missing or certificate-less bundle
// refuses startup. The alternative — accepting a broken bundle — would let
// buildModel silently degrade to the builtin model and hide the misconfiguration.
func TestAIModelCAFileFailsClosed(t *testing.T) {
	base := map[string]string{
		"PROBECTL_AI_MODEL_PROVIDER": "openai",
		"PROBECTL_AI_MODEL_ENDPOINT": "https://llm-gateway.example.internal",
		"PROBECTL_AI_MODEL_NAME":     "gpt-test",
		"PROBECTL_AI_EGRESS_ACK":     AIEgressAckPhrase,
	}
	with := func(caFile string) map[string]string {
		env := map[string]string{"PROBECTL_AI_MODEL_CA_FILE": caFile}
		for k, v := range base {
			env[k] = v
		}
		return env
	}
	dir := t.TempDir()

	if _, err := Load(envFunc(with(filepath.Join(dir, "missing.pem")))); err == nil ||
		!strings.Contains(err.Error(), "PROBECTL_AI_MODEL_CA_FILE") {
		t.Errorf("a missing CA bundle must refuse startup, got %v", err)
	}

	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(envFunc(with(empty))); err == nil ||
		!strings.Contains(err.Error(), "PROBECTL_AI_MODEL_CA_FILE") {
		t.Errorf("a certificate-less CA bundle must refuse startup, got %v", err)
	}

	ca, err := crypto.GenerateCA("probectl-test-llm-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "llm-ca.pem")
	if err := os.WriteFile(good, ca.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(envFunc(with(good)))
	if err != nil {
		t.Fatalf("a valid CA bundle was rejected: %v", err)
	}
	if cfg.AIModelCAFile != good {
		t.Errorf("AIModelCAFile = %q, want %q", cfg.AIModelCAFile, good)
	}
}

// TestAlertCAFilesFailClosed pins the DPR-290 trust bundles for alert
// delivery: a valid bundle loads, a missing or certificate-less one refuses
// startup, and an SMTP bundle without an SMTP address is a misconfiguration.
func TestAlertCAFilesFailClosed(t *testing.T) {
	dir := t.TempDir()
	ca, err := crypto.GenerateCA("probectl-test-alert-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "alert-ca.pem")
	if err := os.WriteFile(good, ca.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	smtp := map[string]string{"PROBECTL_ALERT_SMTP_ADDR": "relay.example.test:587", "PROBECTL_ALERT_SMTP_FROM": "probectl@example.test"}
	with := func(base map[string]string, k, v string) map[string]string {
		env := map[string]string{k: v}
		for bk, bv := range base {
			env[bk] = bv
		}
		return env
	}
	for _, key := range []string{"PROBECTL_ALERT_SMTP_CA_FILE", "PROBECTL_ALERT_WEBHOOK_CA_FILE"} {
		for _, bad := range []string{filepath.Join(dir, "missing.pem"), empty} {
			if _, err := Load(envFunc(with(smtp, key, bad))); err == nil || !strings.Contains(err.Error(), key) {
				t.Errorf("%s=%s must refuse startup naming the key, got %v", key, filepath.Base(bad), err)
			}
		}
	}
	cfg, err := Load(envFunc(with(with(smtp, "PROBECTL_ALERT_SMTP_CA_FILE", good), "PROBECTL_ALERT_WEBHOOK_CA_FILE", good)))
	if err != nil {
		t.Fatalf("valid alert CA bundles refused: %v", err)
	}
	if cfg.AlertSMTPCAFile != good || cfg.AlertWebhookCAFile != good {
		t.Fatalf("alert CA bundles not applied: smtp=%q webhook=%q", cfg.AlertSMTPCAFile, cfg.AlertWebhookCAFile)
	}
	if _, err := Load(envFunc(map[string]string{"PROBECTL_ALERT_SMTP_CA_FILE": good})); err == nil {
		t.Error("an SMTP CA bundle without PROBECTL_ALERT_SMTP_ADDR must be refused as a misconfiguration")
	}
}

// TestNotifyCAFileFailsClosed pins the on-call/ITSM trust bundle: a valid
// bundle loads beside a connector, a missing or certificate-less one refuses
// startup, and a bundle with no connector to use it is a misconfiguration.
func TestNotifyCAFileFailsClosed(t *testing.T) {
	dir := t.TempDir()
	ca, err := crypto.GenerateCA("probectl-test-notify-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "notify-ca.pem")
	if err := os.WriteFile(good, ca.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const key = "PROBECTL_NOTIFY_CA_FILE"
	connectors := "00000000-0000-4000-8000-000000000001|jira|https://jira.internal.example/rest/api/2/issue?project=OPS|svc:word"
	env := func(caFile string) func(string) string {
		return envFunc(map[string]string{"PROBECTL_NOTIFY_CONNECTORS": connectors, key: caFile})
	}
	for _, bad := range []string{filepath.Join(dir, "missing.pem"), empty} {
		if _, err := Load(env(bad)); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s=%s must refuse startup naming the key, got %v", key, filepath.Base(bad), err)
		}
	}
	cfg, err := Load(env(good))
	if err != nil {
		t.Fatalf("a valid connector CA bundle was refused: %v", err)
	}
	if cfg.NotifyCAFile != good {
		t.Fatalf("NotifyCAFile = %q, want %q", cfg.NotifyCAFile, good)
	}
	if _, err := Load(envFunc(map[string]string{key: good})); err == nil || !strings.Contains(err.Error(), key) {
		t.Errorf("a connector CA bundle without a connector must be refused, got %v", err)
	}
}

func TestSIEMCAFileFailsClosed(t *testing.T) {
	dir := t.TempDir()
	ca, err := crypto.GenerateCA("probectl-test-siem-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "siem-ca.pem")
	if err := os.WriteFile(good, ca.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "not-a-ca.pem")
	if err := os.WriteFile(bad, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const key = "PROBECTL_SIEM_CA_FILE"
	env := func(path string) func(string) string {
		return envFunc(map[string]string{
			"PROBECTL_SIEM_ENABLED": "true", "PROBECTL_SIEM_ENDPOINT": "https://siem.example.test/ingest", key: path,
		})
	}
	for _, path := range []string{filepath.Join(dir, "missing.pem"), bad} {
		if _, err := Load(env(path)); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s must refuse startup naming %s, got %v", filepath.Base(path), key, err)
		}
	}
	cfg, err := Load(env(good))
	if err != nil {
		t.Fatalf("valid SIEM CA bundle refused: %v", err)
	}
	if cfg.SIEMCAFile != good {
		t.Fatalf("SIEMCAFile = %q, want %q", cfg.SIEMCAFile, good)
	}
	if _, err := Load(envFunc(map[string]string{key: good})); err == nil || !strings.Contains(err.Error(), "PROBECTL_SIEM_ENABLED") {
		t.Fatalf("unused SIEM CA bundle should be rejected, got %v", err)
	}
	if _, err := Load(envFunc(map[string]string{
		"PROBECTL_SIEM_ENABLED": "true", "PROBECTL_SIEM_ENDPOINT": "http://127.0.0.1:18080", key: good,
	})); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("a SIEM CA bundle on plaintext loopback must be rejected, got %v", err)
	}
}
