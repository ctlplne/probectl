// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/license"
)

func TestGenKeyRefusesToReplaceExistingKeyMaterial(t *testing.T) {
	dir := t.TempDir()
	priv, pub := filepath.Join(dir, "signing.key"), filepath.Join(dir, "signing.pub")
	args := []string{"-out-priv", priv, "-out-pub", pub}
	if err := genKey(args); err != nil {
		t.Fatal(err)
	}
	beforePriv, _ := os.ReadFile(priv)
	beforePub, _ := os.ReadFile(pub)
	if err := genKey(args); err == nil {
		t.Fatal("gen-key replaced an existing signing identity")
	}
	afterPriv, _ := os.ReadFile(priv)
	afterPub, _ := os.ReadFile(pub)
	if !bytes.Equal(beforePriv, afterPriv) || !bytes.Equal(beforePub, afterPub) {
		t.Fatal("existing signing material changed")
	}
	if err := genKey([]string{"-out-priv", priv, "-out-pub", filepath.Join(dir, "other.pub")}); err == nil {
		t.Fatal("existing private key was replaced")
	}
	if err := genKey([]string{"-out-priv", filepath.Join(dir, "other.key"), "-out-pub", pub}); err == nil {
		t.Fatal("existing public key was replaced")
	}
	if err := genKey([]string{"-out-priv", filepath.Join(dir, "same"), "-out-pub", filepath.Join(dir, "same")}); err == nil {
		t.Fatal("same private and public key path accepted")
	}
	link := filepath.Join(dir, "linked.key")
	if err := os.Symlink(priv, link); err == nil {
		if err := genKey([]string{"-out-priv", link, "-out-pub", filepath.Join(dir, "linked.pub")}); err == nil {
			t.Fatal("symlinked private output accepted")
		}
		got, err := os.ReadFile(priv)
		if err != nil || !bytes.Equal(got, beforePriv) {
			t.Fatal("symlink target changed")
		}
	}
}

// DPR-005: the vendor CLI can re-issue a license with its original issue
// date, or mint an already-expired file for grace/read-only drills, and it
// refuses an inverted window at signing time instead of handing out a file
// that fails to load.
func TestSignIssuedFlagBackdatesTheLicense(t *testing.T) {
	dir := t.TempDir()
	priv, pub := filepath.Join(dir, "k.key"), filepath.Join(dir, "k.pub")
	if err := genKey([]string{"-out-priv", priv, "-out-pub", pub}); err != nil {
		t.Fatal(err)
	}
	pubPEM, err := os.ReadFile(pub)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "backdated.json")
	if err := sign([]string{"-key", priv, "-customer", "Drill", "-tier", "msp", "-issued", "2026-01-15", "-expires", "2026-02-15", "-out", out}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	c, err := license.Verify(raw, [][]byte{pubPEM})
	if err != nil {
		t.Fatalf("backdated license must verify (expiry is a state, not a parse error): %v", err)
	}
	if !c.IssuedAt.Equal(time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("issued_at = %s, want 2026-01-15T00:00:00Z", c.IssuedAt)
	}
	if !c.ExpiresAt.Equal(time.Date(2026, 2, 15, 23, 59, 59, 0, time.UTC)) {
		t.Fatalf("expires_at = %s, want 2026-02-15T23:59:59Z", c.ExpiresAt)
	}

	inverted := filepath.Join(dir, "inverted.json")
	if err := sign([]string{"-key", priv, "-customer", "Drill", "-tier", "msp", "-issued", "2026-03-01", "-expires", "2026-02-15", "-out", inverted}); err == nil {
		t.Fatal("an expiry before the issue date must be refused at signing time")
	}
	if _, err := os.Stat(inverted); err == nil {
		t.Fatal("a refused license must not be written")
	}

	// Without -issued the file is issued now, as before.
	now := filepath.Join(dir, "now.json")
	before := time.Now().UTC().Truncate(time.Second)
	if err := sign([]string{"-key", priv, "-customer", "Drill", "-tier", "enterprise", "-expires", "2099-01-01", "-out", now}); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(now)
	c, err = license.Verify(raw, [][]byte{pubPEM})
	if err != nil {
		t.Fatal(err)
	}
	if c.IssuedAt.Before(before) || c.IssuedAt.After(time.Now().UTC().Add(time.Minute)) {
		t.Fatalf("default issued_at = %s, want ≈ now", c.IssuedAt)
	}
}

func TestSignRefusesUnverifiableFeatureClaims(t *testing.T) {
	dir := t.TempDir()
	priv, pub := filepath.Join(dir, "k.key"), filepath.Join(dir, "k.pub")
	if err := genKey([]string{"-out-priv", priv, "-out-pub", pub}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ tier, feature, want string }{
		{"enterprise", "provider_plane", "MSP-only"},
		{"msp", "unknown_feature", "unknown feature"},
	} {
		out := filepath.Join(dir, tc.tier+"-"+tc.feature+".json")
		err := sign([]string{"-key", priv, "-customer", "Drill", "-tier", tc.tier, "-features", tc.feature, "-expires", "2099-01-01", "-out", out})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("sign(%s, %s) = %v, want %q", tc.tier, tc.feature, err, tc.want)
		}
		if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
			t.Errorf("invalid %s feature wrote a license file: %v", tc.feature, statErr)
		}
	}
}

// DPR-024: verify without -pub checks the file against the anchors baked into
// this build. The test binary is keyless, so that path must refuse clearly,
// while an explicit -pub keeps working.
func TestVerifyWithoutPubUsesBakedAnchors(t *testing.T) {
	if license.TrustAnchorCount() != 0 {
		t.Skip("this test binary carries trust anchors; the keyless refusal cannot be observed")
	}
	dir := t.TempDir()
	priv, pub := filepath.Join(dir, "k.key"), filepath.Join(dir, "k.pub")
	if err := genKey([]string{"-out-priv", priv, "-out-pub", pub}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "lic.json")
	if err := sign([]string{"-key", priv, "-customer", "Anchors", "-tier", "enterprise", "-expires", "2099-01-01", "-out", out}); err != nil {
		t.Fatal(err)
	}
	err := verify([]string{"-file", out})
	if err == nil || !strings.Contains(err.Error(), "no license trust anchors") {
		t.Fatalf("keyless build must refuse verify without -pub and say why, got %v", err)
	}
	if err := verify([]string{"-file", out, "-pub", pub}); err != nil {
		t.Fatalf("verify with -pub: %v", err)
	}
}
