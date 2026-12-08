// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build darwin || linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestOfflineSupportBundleCreatesPrivateFileAndRefusesExistingPath(t *testing.T) {
	// A zero umask makes the requested mode visible and catches os.Create's
	// ambient 0666 default. Tests in this package do not run in parallel.
	prior := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(prior) })
	t.Setenv("PROBECTL_DATABASE_URL", "postgres://probectl:test-only@127.0.0.1:1/probectl?sslmode=disable")
	t.Setenv("PROBECTL_SESSION_HMAC_KEY", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	dir := t.TempDir()
	path := filepath.Join(dir, "support.tar.gz")
	if err := supportBundle([]string{"-o", path}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("support bundle mode = %#o, want 0600", got)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := supportBundle([]string{"-o", path}); err == nil {
		t.Fatal("existing support bundle was silently overwritten")
	}
	link := filepath.Join(dir, "redirect.tar.gz")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := supportBundle([]string{"-o", link}); err == nil {
		t.Fatal("symlink output path was followed")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, before) {
		t.Fatal("refused output path changed the existing bundle")
	}
}
