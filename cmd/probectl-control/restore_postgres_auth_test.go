// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The PostgreSQL command is a recorder, not a database. These cases establish
// the ordering boundary: no backup-open refusal may reach superuser SQL.
func TestRestorePostgresAuthenticatesArtifactsBeforeSuperuserCommands(t *testing.T) {
	rootDir := t.TempDir()
	pgCalls := filepath.Join(rootDir, "pg-calls")
	pgInput := filepath.Join(rootDir, "pg-input")
	pgStub := filepath.Join(rootDir, "pg-stub")
	opener := filepath.Join(rootDir, "backup-open-stub")
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(pgStub, "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$PROBECTL_TEST_PG_CALLS\"\ncat >> \"$PROBECTL_TEST_PG_INPUT\"\n")
	write(opener, `#!/bin/sh
test "$1" = backup-open || exit 2
case "$(cat)" in
  sealed-dump) printf 'dump-body\n' ;;
  sealed-roles) printf '%s\nCREATE ROLE probectl_app;\n' "-- probectl-dump-sha256=$PROBECTL_TEST_DUMP_HASH" ;;
  sealed-other-roles) printf '%s\nCREATE ROLE probectl_app;\n' '-- probectl-dump-sha256=wrong' ;;
  *) exit 3 ;;
esac
`)
	for _, path := range []string{pgStub, opener} {
		if err := os.Chmod(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	checksum := func(path string) string {
		t.Helper()
		cmd := exec.Command("sha256sum", filepath.Base(path))
		cmd.Dir = filepath.Dir(path)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		write(path+".sha256", string(out))
		return strings.Fields(string(out))[0]
	}
	run := func(path, hash string) (string, error) {
		t.Helper()
		_ = os.Remove(pgCalls)
		_ = os.Remove(pgInput)
		cmd := exec.Command("bash", filepath.Join(repoRoot(t), "scripts/restore_postgres.sh"), path)
		cmd.Env = append(os.Environ(),
			"PROBECTL_PG_EXEC="+pgStub,
			"PROBECTL_CONTROL_BIN="+opener,
			"PROBECTL_TEST_PG_CALLS="+pgCalls,
			"PROBECTL_TEST_PG_INPUT="+pgInput,
			"PROBECTL_TEST_DUMP_HASH="+hash,
			"PROBECTL_ENVELOPE_KEY=dummy-test-key",
			"PROBECTL_RESTORE_ROLES_SQL=",
			"PROBECTL_PLAINTEXT_RESTORE_ACK=",
		)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	assertNoPG := func(label string) {
		t.Helper()
		if data, err := os.ReadFile(pgCalls); err == nil {
			t.Fatalf("%s reached superuser command: %s", label, data)
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}

	legacy := filepath.Join(rootDir, "legacy.dump")
	write(legacy, "dummy dump\n")
	checksum(legacy)
	write(legacy+".roles.sql", "CREATE ROLE injected SUPERUSER;\n")
	if out, err := run(legacy, ""); err == nil {
		t.Fatalf("unsealed SQL executed without break-glass acknowledgment: %s", out)
	}
	assertNoPG("unsealed roles SQL")

	dump := filepath.Join(rootDir, "postgres.dump.pbk")
	roles := dump + ".roles.pbk"
	write(dump, "sealed-dump")
	hash := checksum(dump)
	write(roles, "tampered-roles")
	checksum(roles) // An attacker can recompute an unkeyed sidecar.
	if out, err := run(dump, hash); err == nil {
		t.Fatalf("tampered sealed roles executed: %s", out)
	}
	assertNoPG("tampered roles")

	write(roles, "sealed-other-roles")
	checksum(roles)
	if out, err := run(dump, hash); err == nil {
		t.Fatalf("authenticated roles from another dump executed: %s", out)
	}
	assertNoPG("swapped roles")

	write(roles, "sealed-roles")
	checksum(roles)
	if out, err := run(dump, hash); err != nil {
		t.Fatalf("authenticated pair did not restore: %v\n%s", err, out)
	}
	input, err := os.ReadFile(pgInput)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(input), "CREATE ROLE probectl_app;") || !strings.Contains(string(input), "dump-body") {
		t.Fatalf("authenticated inputs did not reach restore: %q", input)
	}
	write(dump, "tampered-dump")
	checksum(dump)
	if out, err := run(dump, hash); err == nil {
		t.Fatalf("tampered sealed dump executed: %s", out)
	}
	assertNoPG("tampered dump")
}
