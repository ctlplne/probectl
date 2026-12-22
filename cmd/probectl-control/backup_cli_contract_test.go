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
	"slices"
	"strings"
	"testing"
)

// OPS-001 / RESIL-001 / OPS-003: the shipped restore Job and the documented PITR
// recipes invoke `probectl-control backup-seal` / `backup-open` as STDIN→STDOUT
// filters. backup.go defines ONLY -key-file/-key-id (flag.ContinueOnError), so a
// recipe that passes --in/--out is a hard break: the binary errors with "flag
// provided but not defined". These guards read the literal artifacts an operator
// runs and fail the build if any recipe drifts back to a flag the CLI lacks —
// the original defect that hid because no test exercised the encrypted path.

// repoRoot walks up from the test's CWD to the module root (the dir with go.mod).
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		dir = filepath.Dir(dir)
	}
	t.Fatal("could not locate repo root (go.mod)")
	return ""
}

func readArtifact(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

func namedYAMLBlocks(body, name string) []string {
	lines := strings.Split(body, "\n")
	marker := "- name: " + name
	var blocks []string
	for i, line := range lines {
		if strings.TrimSpace(line) != marker {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		end := i + 1
		for end < len(lines) {
			next := lines[end]
			trimmed := strings.TrimSpace(next)
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				nextIndent := len(next) - len(strings.TrimLeft(next, " "))
				if nextIndent <= indent {
					break
				}
			}
			end++
		}
		blocks = append(blocks, strings.Join(lines[i:end], "\n"))
	}
	return blocks
}

func TestDistrolessControlImageCommandsNeedNoShell(t *testing.T) {
	compose := readArtifact(t, "deploy/compose/probectl.yml")
	certgenStart := strings.Index(compose, "\n  certgen:\n")
	controlStart := strings.Index(compose, "\n  control:\n")
	if certgenStart < 0 || controlStart <= certgenStart {
		t.Fatal("deploy/compose/probectl.yml must contain certgen followed by control")
	}
	// Scope to the certgen SERVICE block only — it ends at the next top-level
	// (2-space-indented) service key, NOT at `control`. TEN-01 placed the
	// migrate and pg-appuser one-shots between certgen and control, and
	// pg-appuser legitimately uses a shell entrypoint because it runs the
	// non-distroless postgres image. This contract is about certgen, which runs
	// the distroless control image and must not override its entrypoint.
	certgen := certgenServiceBlock(compose[certgenStart+1:])
	if strings.Contains(certgen, "/bin/sh") || strings.Contains(certgen, "entrypoint:") {
		t.Fatal("Compose certgen uses the distroless control image, so it cannot override the image entrypoint with a shell")
	}
	if !strings.Contains(certgen, `command: ["gen-cert", "--if-missing", "/certs"]`) {
		t.Fatal("Compose certgen must invoke the control binary's idempotent gen-cert mode directly")
	}

	for _, tc := range []struct {
		path  string
		count int
	}{
		{"deploy/helm/probectl/templates/backup-cronjobs.yaml", 3},
		{"deploy/helm/probectl/templates/restore-job.yaml", 2},
	} {
		blocks := namedYAMLBlocks(readArtifact(t, tc.path), "stage-probectl")
		if len(blocks) != tc.count {
			t.Fatalf("%s: found %d stage-probectl blocks, want %d", tc.path, len(blocks), tc.count)
		}
		for i, block := range blocks {
			if strings.Contains(block, "/bin/sh") {
				t.Errorf("%s stage-probectl block %d invokes /bin/sh, but the distroless control image has no shell", tc.path, i+1)
			}
			if !strings.Contains(block, `command: ["/usr/local/bin/app"]`) ||
				!strings.Contains(block, `args: ["stage-binary", `) {
				t.Errorf("%s stage-probectl block %d must invoke the app-native stage-binary helper directly:\n%s", tc.path, i+1, block)
			}
		}
	}
}

// certgenServiceBlock returns the YAML of the certgen service only. s must
// begin at the "  certgen:" header line; the block ends at the next top-level
// (2-space-indented) line — the following service or the comment that
// introduces it — so sibling services are never folded in.
func certgenServiceBlock(s string) string {
	lines := strings.Split(s, "\n")
	var b strings.Builder
	for i, line := range lines {
		if i > 0 && isComposeTopLevelLine(line) {
			break
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// isComposeTopLevelLine reports whether line sits at exactly 2 spaces of indent
// and is not blank — i.e. a service key or an inter-service comment under the
// compose `services:` map.
func isComposeTopLevelLine(line string) bool {
	return strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && strings.TrimSpace(line) != ""
}

// backupBadFlags are the flags backup.go does NOT define. Their appearance next
// to a backup-seal/backup-open invocation is the OPS-001/003 defect.
var backupBadFlags = []string{"--in ", "--in=", "--out ", "--out=", "--in %p", "--out %p", "--in -", "--out -"}

// stripComments drops shell/YAML/markdown comment lines (a leading '#', possibly
// indented) so that an explanatory note like "it has NO --in/--out flags" does
// not trip the guard — only EXECUTED command lines are checked.
func stripComments(body string) string {
	var b strings.Builder
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func assertNoBadBackupFlags(t *testing.T, name, body string) {
	t.Helper()
	if !strings.Contains(body, "backup-seal") && !strings.Contains(body, "backup-open") {
		t.Fatalf("%s: expected a backup-seal/backup-open invocation to guard, found none (did the file move?)", name)
	}
	executable := stripComments(body)
	for _, bad := range backupBadFlags {
		if strings.Contains(executable, bad) {
			t.Errorf("%s: contains %q — backup.go defines NO such flag; it reads stdin/stdout. "+
				"Use shell redirection (< in, > out) and the KEK env/-key-file instead.", name, bad)
		}
	}
}

func TestRestoreJobInvokesBackupOpenAsRealCLI(t *testing.T) {
	body := readArtifact(t, "deploy/helm/probectl/templates/restore-job.yaml")
	assertNoBadBackupFlags(t, "restore-job.yaml", body)

	// The control-plane image installs the binary at /usr/local/bin/app
	// (deploy/docker/Dockerfile), NOT /usr/bin/probectl-control.
	if strings.Contains(body, "/usr/bin/probectl-control") {
		t.Error("restore-job.yaml stages /usr/bin/probectl-control, but the image only ships /usr/local/bin/app")
	}
	if !strings.Contains(body, "/usr/local/bin/app") {
		t.Error("restore-job.yaml must copy the binary from /usr/local/bin/app (the real Dockerfile path)")
	}
	// backup-open must read the sealed file on stdin (shell redirection), after
	// the backup path has been verified from the backups PVC.
	if !strings.Contains(body, "backup-open") || !strings.Contains(body, "backup=\"/backups/${backup_file}\"") || !strings.Contains(body, "backup-open < \"${backup}\"") {
		t.Error("restore-job.yaml must feed the verified sealed backup into backup-open via stdin redirection")
	}
}

func TestRestoreJobVerifiesChecksumBeforeMutatingPostgres(t *testing.T) {
	body := readArtifact(t, "deploy/helm/probectl/templates/restore-job.yaml")
	stripped := stripComments(body)

	idxChecksum := strings.Index(stripped, "sha256sum -c")
	idxOpen := strings.Index(stripped, "backup-open")
	idxRestore := strings.Index(stripped, "pg_restore")
	idxMigrate := strings.Index(stripped, "migrate")
	for name, idx := range map[string]int{
		"sha256sum -c": idxChecksum,
		"backup-open":  idxOpen,
		"pg_restore":   idxRestore,
		"migrate":      idxMigrate,
	} {
		if idx < 0 {
			t.Fatalf("restore-job.yaml missing %s in executable restore path", name)
		}
	}
	if idxChecksum >= idxOpen || idxOpen >= idxRestore || idxRestore >= idxMigrate {
		t.Fatalf("restore order must be checksum -> backup-open -> pg_restore -> migrate; indexes checksum=%d open=%d restore=%d migrate=%d",
			idxChecksum, idxOpen, idxRestore, idxMigrate)
	}
	for _, want := range []string{
		"test -s \"${sha}\"",
		"test -s \"${work}\"",
		"restore-work",
		"emptyDir: {}",
	} {
		if !strings.Contains(stripped, want) {
			t.Fatalf("restore-job.yaml missing %q — corrupt .pbk/.sha256 must fail before database mutation", want)
		}
	}
	if strings.Contains(stripped, "| pg_restore") {
		t.Fatal("restore-job.yaml must not pipe backup-open directly into pg_restore without pipefail")
	}
}

func TestRestoreJobCorruptChecksumStopsBeforePostgresMutation(t *testing.T) {
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Skipf("sha256sum not available for restore-job corrupt-checksum drill: %v", err)
	}

	tmp := t.TempDir()
	backups := filepath.Join(tmp, "backups")
	shared := filepath.Join(tmp, "shared")
	workdir := filepath.Join(tmp, "restore-work")
	bin := filepath.Join(tmp, "bin")
	for _, dir := range []string{backups, shared, workdir, bin} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	backupFile := "postgres-probectl-corrupt.dump.pbk"
	if err := os.WriteFile(filepath.Join(backups, backupFile), []byte("sealed backup bytes"), 0o600); err != nil {
		t.Fatalf("write corrupt pbk: %v", err)
	}
	if err := os.WriteFile(filepath.Join(backups, backupFile+".sha256"), []byte(strings.Repeat("0", 64)+"  "+backupFile+"\n"), 0o600); err != nil {
		t.Fatalf("write corrupt checksum: %v", err)
	}

	openMarker := filepath.Join(tmp, "backup-open-called")
	mutationMarker := filepath.Join(tmp, "pg-restore-called")
	fakeControl := "#!/bin/sh\nprintf 'backup-open reached\\n' > \"$PROBECTL_TEST_OPEN_MARKER\"\ncat\n"
	if err := os.WriteFile(filepath.Join(shared, "probectl-control"), []byte(fakeControl), 0o755); err != nil {
		t.Fatalf("write fake probectl-control: %v", err)
	}
	fakeRestore := "#!/bin/sh\nprintf 'pg_restore reached\\n' > \"$PROBECTL_TEST_MUTATION_MARKER\"\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "pg_restore"), []byte(fakeRestore), 0o755); err != nil {
		t.Fatalf("write fake pg_restore: %v", err)
	}

	script := `
set -euo pipefail
backup_file="${BACKUP_FILE}"
backup="${BACKUPS}/${backup_file}"
sha="${backup}.sha256"
work="${WORKDIR}/postgres.dump"
trap 'rm -f "${work}"' EXIT
test -s "${backup}"
test -s "${sha}"
(cd "${BACKUPS}" && sha256sum -c "${backup_file}.sha256" >/dev/null)
"${SHARED}/probectl-control" backup-open < "${backup}" > "${work}"
test -s "${work}"
pg_restore --clean --if-exists --no-owner -h "postgres" -U "$PGUSER" -d "probectl" "${work}"
`
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(os.Environ(),
		"BACKUP_FILE="+backupFile,
		"BACKUPS="+backups,
		"WORKDIR="+workdir,
		"SHARED="+shared,
		"PGUSER=probectl",
		"PROBECTL_TEST_OPEN_MARKER="+openMarker,
		"PROBECTL_TEST_MUTATION_MARKER="+mutationMarker,
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("corrupt checksum restore drill unexpectedly succeeded:\n%s", out)
	}
	for _, marker := range []struct {
		path string
		name string
	}{
		{openMarker, "backup-open"},
		{mutationMarker, "pg_restore"},
	} {
		if _, statErr := os.Stat(marker.path); !os.IsNotExist(statErr) {
			t.Fatalf("corrupt checksum reached %s before failing; marker err=%v output:\n%s", marker.name, statErr, out)
		}
	}
}

func TestPITRRecipesUseRealCLI(t *testing.T) {
	body := readArtifact(t, "docs/ops/backup-restore.md")
	assertNoBadBackupFlags(t, "docs/ops/backup-restore.md", body)
	stripped := stripComments(body)
	for _, want := range []struct{ substr, why string }{
		{".dump.pbk.sha256", "operators must verify the sealed backup checksum before restore"},
		{".dump.pbk.roles.pbk.sha256", "operators must verify the sealed roles companion checksum"},
		{"./scripts/restore_postgres.sh /srv/probectl-backups/postgres-probectl-<ts>.dump.pbk", "the restore script must authenticate the sealed dump directly"},
		{"Checksum sidecars are required restore inputs", "the runbook must not describe checksum verification as optional"},
	} {
		if !strings.Contains(stripped, want.substr) {
			t.Errorf("docs/ops/backup-restore.md: missing %q — %s", want.substr, want.why)
		}
	}
}

func TestObjectStoreBackupRestoreContracts(t *testing.T) {
	backup := stripComments(readArtifact(t, "scripts/backup_objectstore.sh"))
	restore := stripComments(readArtifact(t, "scripts/restore_objectstore.sh"))
	drill := stripComments(readArtifact(t, "scripts/backup_restore_drill.sh"))
	helm := readArtifact(t, "deploy/helm/probectl/templates/backup-cronjobs.yaml")

	assertNoBadBackupFlags(t, "scripts/backup_objectstore.sh", backup)
	assertNoBadBackupFlags(t, "scripts/restore_objectstore.sh", restore)
	for _, want := range []struct{ body, substr, why string }{
		{backup, "PROBECTL_OBJECTSTORE_MODE:-filesystem", "filesystem must be the explicit self-hosted default"},
		{backup, "custom S3/MinIO endpoint must use verified https://", "custom object-store TLS must fail closed"},
		{backup, "get-object-lock-configuration", "the backup destination must be queried for retention policy"},
		{backup, `= "COMPLIANCE"`, "the S3/MinIO destination must provide immutable compliance retention"},
		{backup, "--sse AES256", "remote object copies must request encryption at rest by default"},
		{backup, "refusing symlink/special object-store entry", "filesystem archives must reject unsafe entry types"},
		{restore, `ACK}" = "replace-objectstore"`, "destructive replacement must require the exact operator acknowledgment"},
		{restore, "sha256sum -c", "sealed filesystem artifacts must be verified before opening"},
		{restore, "get-object-lock-configuration", "the restored S3/MinIO WORM target must enforce immutable retention"},
		{restore, ".pre-restore-", "the prior object tree must be preserved for rollback"},
		{drill, "go run ./test/drill/wormfixture", "the drill must create a genuinely signed WORM segment"},
		{drill, "backup_objectstore.sh", "the drill must exercise the shipped object backup script"},
		{drill, "restore_objectstore.sh", "the drill must exercise the shipped object restore script"},
		{drill, "restored WORM signature bytes changed", "the drill must compare signed evidence bytes after restore"},
		{helm, "objectstore-backup", "backup.enabled must include the object-store CronJob"},
		{helm, "readOnly: true", "the source object-store PVC must be immutable to the backup job"},
	} {
		if !strings.Contains(want.body, want.substr) {
			t.Errorf("missing %q — %s", want.substr, want.why)
		}
	}
	for name, body := range map[string]string{"backup": backup, "restore": restore} {
		if strings.Contains(body, "--no-verify-ssl") || strings.Contains(body, "http://") {
			t.Errorf("object-store %s script contains a TLS-verification bypass or plaintext endpoint", name)
		}
	}

	idxChecksum := strings.Index(restore, "sha256sum -c")
	idxOpen := strings.Index(restore, `"${open_cmd[@]}"`)
	idxSwap := strings.Index(restore, `mv "${target_abs}" "${old}"`)
	if idxChecksum < 0 || idxOpen < 0 || idxSwap < 0 || idxChecksum >= idxOpen || idxOpen >= idxSwap {
		t.Fatalf("filesystem restore order must be checksum -> authenticated open -> directory swap; indexes checksum=%d open=%d swap=%d", idxChecksum, idxOpen, idxSwap)
	}
}

func TestObjectStoreS3ModeUsesLockedEncryptedVerifiedCopies(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(tmp, "aws.log")
	fakeAWS := `#!/bin/sh
printf '%s\n' "$*" >> "$AWS_LOG"
case " $* " in
  *" s3api get-object-lock-configuration "*) printf '%s\n' "${AWS_LOCK_MODE:-}" ;;
  *" s3api list-objects-v2 "*) printf 'probectl/20260714T000000Z/tenant/a/one.png\nprobectl/20260714T000000Z/tenant/a/two.png\n' ;;
  *" s3 cp "*"s3://dr-backups/"*"/one.png - "*) printf 'one' ;;
  *" s3 cp "*"s3://dr-backups/"*"/two.png - "*) printf 'two' ;;
  *" s3 cp "*"s3://live-objects/"*"/one.png - "*) printf 'one' ;;
  *" s3 cp "*"s3://live-objects/"*"/two.png - "*) printf '%s' "${AWS_RESTORED_TWO:-two}" ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(fakeAWS), 0o755); err != nil {
		t.Fatal(err)
	}
	root := repoRoot(t)
	baseEnv := append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"AWS_LOG="+logPath,
		"PROBECTL_OBJECTSTORE_MODE=s3",
		"PROBECTL_OBJECTSTORE_S3_URI=s3://live-objects/probectl",
	)
	commandEnv := func(extra ...string) []string {
		env := slices.Clone(baseEnv)
		return append(env, extra...)
	}

	backup := exec.Command("bash", filepath.Join(root, "scripts/backup_objectstore.sh"), "s3://dr-backups/probectl")
	backup.Env = commandEnv("AWS_LOCK_MODE=COMPLIANCE")
	if out, err := backup.CombinedOutput(); err != nil {
		t.Fatalf("locked S3 backup failed: %v\n%s", err, out)
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logBody := string(logBytes)
	for _, want := range []string{"get-object-lock-configuration", "s3 sync", "--sse AES256", "--dryrun --delete"} {
		if !strings.Contains(logBody, want) {
			t.Errorf("S3 backup did not call aws with %q; log:\n%s", want, logBody)
		}
	}

	restore := exec.Command("bash", filepath.Join(root, "scripts/restore_objectstore.sh"), "s3://dr-backups/probectl/20260714T000000Z", "s3://live-objects/probectl")
	restore.Env = commandEnv("AWS_LOCK_MODE=COMPLIANCE", "PROBECTL_OBJECTSTORE_RESTORE_ACK=replace-objectstore")
	if out, err := restore.CombinedOutput(); err != nil || !strings.Contains(string(out), "2 objects compared by content") {
		t.Fatalf("locked S3 restore failed: %v\n%s", err, out)
	}
	// A sync judges by size and date, so an object with other contents of the
	// same size got past it.
	corrupt := exec.Command("bash", filepath.Join(root, "scripts/restore_objectstore.sh"), "s3://dr-backups/probectl/20260714T000000Z", "s3://live-objects/probectl")
	corrupt.Env = commandEnv("AWS_LOCK_MODE=COMPLIANCE", "PROBECTL_OBJECTSTORE_RESTORE_ACK=replace-objectstore", "AWS_RESTORED_TWO=owt")
	if out, err := corrupt.CombinedOutput(); err == nil || !strings.Contains(string(out), "tenant/a/two.png differs from its backup") {
		t.Fatalf("a restored object with other contents passed: %v\n%s", err, out)
	}
	listing := exec.Command("bash", filepath.Join(root, "scripts/restore_objectstore.sh"), "s3://dr-backups/probectl/20260714T000000Z", "s3://live-objects/probectl")
	listing.Env = commandEnv("AWS_LOCK_MODE=COMPLIANCE", "PROBECTL_OBJECTSTORE_RESTORE_ACK=replace-objectstore", "AWS_RESTORED_TWO=owt", "PROBECTL_OBJECTSTORE_S3_VERIFY=listing")
	if out, err := listing.CombinedOutput(); err != nil || !strings.Contains(string(out), "contents were NOT compared") {
		t.Fatalf("a listing-only restore has to say what it left out: %v\n%s", err, out)
	}

	insecure := exec.Command("bash", filepath.Join(root, "scripts/backup_objectstore.sh"), "s3://dr-backups/probectl")
	insecure.Env = commandEnv("AWS_LOCK_MODE=COMPLIANCE", "PROBECTL_OBJECTSTORE_S3_ENDPOINT=http://minio.internal:9000")
	if out, err := insecure.CombinedOutput(); err == nil || !strings.Contains(string(out), "must use verified https://") {
		t.Fatalf("plaintext MinIO endpoint must fail closed; err=%v output=%s", err, out)
	}

	unlocked := exec.Command("bash", filepath.Join(root, "scripts/backup_objectstore.sh"), "s3://dr-backups/probectl")
	unlocked.Env = commandEnv("AWS_LOCK_MODE=GOVERNANCE")
	if out, err := unlocked.CombinedOutput(); err == nil || !strings.Contains(string(out), "Object Lock COMPLIANCE") {
		t.Fatalf("non-COMPLIANCE destination must fail closed; err=%v output=%s", err, out)
	}
}

func TestRestorePostgresRequiresChecksumBeforeMutation(t *testing.T) {
	body := readArtifact(t, "scripts/restore_postgres.sh")
	assertNoBadBackupFlags(t, "scripts/restore_postgres.sh", body)
	stripped := stripComments(body)

	idxMissing := strings.Index(stripped, "missing checksum sidecar")
	idxChecksum := strings.Index(stripped, "sha256sum -c")
	idxDrop := strings.Index(stripped, "DROP DATABASE")
	idxRestore := strings.Index(stripped, "pg_restore")
	idxOpen := strings.Index(stripped, `"${open_cmd[@]}" < "${WORK_DIR}/dump.pbk" > /dev/null`)
	idxRolesOpen := strings.Index(stripped, `"${open_cmd[@]}" < "${WORK_DIR}/roles.pbk" | sed -n '1p'`)
	for name, idx := range map[string]int{
		"missing checksum sidecar": idxMissing,
		"sha256sum -c":             idxChecksum,
		"DROP DATABASE":            idxDrop,
		"pg_restore":               idxRestore,
		"dump backup-open":         idxOpen,
		"roles backup-open":        idxRolesOpen,
	} {
		if idx < 0 {
			t.Fatalf("restore_postgres.sh missing %s in executable restore path", name)
		}
	}
	if idxMissing >= idxChecksum || idxChecksum >= idxOpen || idxOpen >= idxRolesOpen || idxRolesOpen >= idxDrop || idxDrop >= idxRestore {
		t.Fatalf("restore_postgres.sh order must be require sidecar -> checksum -> authenticate dump/roles -> drop -> pg_restore; indexes missing=%d checksum=%d dump_open=%d roles_open=%d drop=%d restore=%d",
			idxMissing, idxChecksum, idxOpen, idxRolesOpen, idxDrop, idxRestore)
	}
	if strings.Contains(stripped, "if [ -f \"${DUMP}.sha256\" ]") {
		t.Fatal("restore_postgres.sh must require the checksum sidecar, not treat it as optional")
	}
}

func TestRestoreClickHouseRequiresChecksumBeforeMutation(t *testing.T) {
	body := readArtifact(t, "scripts/restore_clickhouse.sh")
	stripped := stripComments(body)

	idxMissing := strings.Index(stripped, "missing checksum sidecar")
	idxChecksum := strings.Index(stripped, "sha256sum -c")
	idxOpen := strings.Index(stripped, "backup-open")
	idxCopy := strings.Index(stripped, "docker compose -f \"${COMPOSE_FILE}\" cp")
	idxDrop := strings.Index(stripped, "DROP DATABASE")
	idxRestore := strings.Index(stripped, "RESTORE DATABASE")
	for name, idx := range map[string]int{
		"missing checksum sidecar": idxMissing,
		"sha256sum -c":             idxChecksum,
		"backup-open":              idxOpen,
		"docker compose cp":        idxCopy,
		"DROP DATABASE":            idxDrop,
		"RESTORE DATABASE":         idxRestore,
	} {
		if idx < 0 {
			t.Fatalf("restore_clickhouse.sh missing %s in executable restore path", name)
		}
	}
	if idxMissing >= idxChecksum || idxChecksum >= idxOpen || idxOpen >= idxCopy || idxCopy >= idxDrop || idxDrop >= idxRestore {
		t.Fatalf("restore_clickhouse.sh order must be require sidecar -> verify checksum -> backup-open -> copy -> drop -> restore; indexes missing=%d checksum=%d open=%d copy=%d drop=%d restore=%d",
			idxMissing, idxChecksum, idxOpen, idxCopy, idxDrop, idxRestore)
	}
	if strings.Contains(stripped, "if [ -f \"${ZIP}.sha256\" ]") {
		t.Fatal("restore_clickhouse.sh must require the checksum sidecar, not treat it as optional")
	}
}

func TestRestoreJobVerifiesChecksumBeforeMutatingClickHouse(t *testing.T) {
	body := readArtifact(t, "deploy/helm/probectl/templates/restore-job.yaml")
	stripped := stripComments(body)
	idxStart := strings.Index(stripped, "name: ch-restore")
	if idxStart < 0 {
		t.Fatal("restore-job.yaml missing ClickHouse restore container")
	}
	ch := stripped[idxStart:]

	idxSidecar := strings.Index(ch, "test -s \"${sha}\"")
	idxChecksum := strings.Index(ch, "sha256sum -c")
	idxOpen := strings.Index(ch, "backup-open")
	idxDrop := strings.Index(ch, "DROP DATABASE")
	idxRestore := strings.Index(ch, "RESTORE DATABASE")
	for name, idx := range map[string]int{
		"test -s \"${sha}\"": idxSidecar,
		"sha256sum -c":       idxChecksum,
		"backup-open":        idxOpen,
		"DROP DATABASE":      idxDrop,
		"RESTORE DATABASE":   idxRestore,
	} {
		if idx < 0 {
			t.Fatalf("restore-job.yaml ClickHouse restore path missing %s", name)
		}
	}
	if idxSidecar >= idxChecksum || idxChecksum >= idxOpen || idxOpen >= idxDrop || idxDrop >= idxRestore {
		t.Fatalf("ClickHouse restore Job order must be require sidecar -> verify checksum -> backup-open -> drop -> restore; indexes sidecar=%d checksum=%d open=%d drop=%d restore=%d",
			idxSidecar, idxChecksum, idxOpen, idxDrop, idxRestore)
	}
	if strings.Contains(ch, "if [ -f \"${backup}.sha256\" ]") {
		t.Fatal("ClickHouse restore Job must require the checksum sidecar, not treat it as optional")
	}
}

// OPS-005 / RESIL-003: the CI backup-drill must exercise the SEALED .pbk path
// end-to-end — the path the shipped restore Job actually carries — not the
// plaintext pg_dump. The Postgres backup script now seals at write time, so the
// drill must set an envelope KEK, receive a .dump.pbk from backup_postgres.sh,
// verify no plaintext dump was left behind, then restore through the script's
// authenticated backup-open checks for both the dump and its roles companion.
func TestBackupDrillExercisesSealedPBKPath(t *testing.T) {
	drill := readArtifact(t, "scripts/backup_restore_drill.sh")

	stripped := stripComments(drill)
	for _, want := range []struct{ substr, why string }{
		{"PROBECTL_ENVELOPE_KEY", "the drill must set an envelope KEK so the sealed path is real"},
		{"PROBECTL_CONTROL_BIN", "the drill must pass the sealing binary to backup_postgres.sh"},
		{"backup_postgres.sh", "the drill must exercise the shipped Postgres backup entrypoint"},
		{".pbk", "the drill must produce/round-trip a .pbk artifact, not just a plaintext .dump"},
		{"left a plaintext .dump", "the drill must fail if backup_postgres.sh writes the raw tenant dump"},
		{"./scripts/restore_postgres.sh \"${PBK}\"", "the drill must pass the sealed dump to authenticated restore"},
		{"sha256sum -c \"$(basename \"${PBK}\").sha256\"", "the drill must verify the sealed .pbk sidecar before backup-open"},
		{"test -s \"${PBK}.roles.pbk\"", "the drill must require a sealed roles companion"},
		{"tenant_id", "the ClickHouse regional-loss proof must query restored telemetry by tenant"},
		{"clickhouse-probectl-*.zip.pbk", "the ClickHouse drill must require the sealed telemetry backup artifact"},
		{"backup_clickhouse left a raw .zip", "the drill must fail if ClickHouse leaves a raw off-box zip"},
		{"PROBECTL_CLICKHOUSE_BACKUP_ACK=encrypted-clickhouse-backup-target", "the ClickHouse drill must explicitly acknowledge the encrypted backup target"},
		{"clickhouse regional-loss drill: PASS", "the drill must print an explicit telemetry DR receipt"},
		{"default shipped telemetry RPO <= 24h", "the drill receipt must name the numeric shipped telemetry RPO"},
	} {
		if !strings.Contains(stripped, want.substr) {
			t.Errorf("backup_restore_drill.sh: missing %q — %s (OPS-005)", want.substr, want.why)
		}
	}
	if strings.Contains(stripped, "DECRYPTED=") {
		t.Error("backup_restore_drill.sh must not stage a plaintext Postgres dump")
	}
}

func TestClickHouseBackupsRequireEncryptedTargetAck(t *testing.T) {
	for _, tc := range []struct {
		rel  string
		want string
	}{
		{rel: "scripts/backup_clickhouse.sh", want: "PROBECTL_CLICKHOUSE_BACKUP_ACK=encrypted-clickhouse-backup-target"},
		{rel: "deploy/helm/probectl/templates/backup-cronjobs.yaml", want: "backup.clickhouse.encryptedTargetAck=encrypted-clickhouse-backup-target"},
	} {
		body := stripComments(readArtifact(t, tc.rel))
		if !strings.Contains(body, tc.want) {
			t.Fatalf("%s must require exact ClickHouse encrypted-target custody ack %q", tc.rel, tc.want)
		}
		if !strings.Contains(body, "tenant telemetry") {
			t.Fatalf("%s must state that the raw ClickHouse artifact contains tenant telemetry", tc.rel)
		}
	}
}

func TestStandaloneClickHouseBackupsAreSealedOrEncryptedTargetAck(t *testing.T) {
	for _, tc := range []struct {
		rel         string
		rawFallback bool
		ack         string
	}{
		{
			rel:         "scripts/backup_clickhouse.sh",
			rawFallback: true,
			ack:         "PROBECTL_CLICKHOUSE_BACKUP_ACK",
		},
		{
			rel:         "deploy/backup/compose-backup.yml",
			rawFallback: true,
			ack:         "PROBECTL_CLICKHOUSE_BACKUP_ACK",
		},
		{rel: "deploy/backup/k8s-cronjob-clickhouse.yaml"},
		{
			rel:         "deploy/helm/probectl/templates/backup-cronjobs.yaml",
			rawFallback: true,
			ack:         "backup.clickhouse.encryptedTargetAck",
		},
	} {
		body := readArtifact(t, tc.rel)
		assertNoBadBackupFlags(t, tc.rel, body)
		stripped := stripComments(body)
		for _, want := range []struct{ substr, why string }{
			{"backup-seal", "the default ClickHouse backup path must stream through the envelope sealer"},
			{".zip", "the default ClickHouse backup must start from a native ClickHouse zip"},
			{".pbk", "the default ClickHouse artifact must be sealed, not a raw telemetry zip"},
		} {
			if !strings.Contains(stripped, want.substr) {
				t.Errorf("%s: missing %q — %s (CRYPTO-001)", tc.rel, want.substr, want.why)
			}
		}
		if tc.rawFallback {
			for _, want := range []struct{ substr, why string }{
				{tc.ack, "raw zip output must require an explicit encrypted-target acknowledgment"},
				{"encrypted-clickhouse-backup-target", "the acknowledgment value must be exact and searchable"},
				{"tenant telemetry", "operators must be told the raw staging zip contains tenant telemetry"},
			} {
				if !strings.Contains(stripped, want.substr) {
					t.Errorf("%s: missing %q — %s (CRYPTO-001)", tc.rel, want.substr, want.why)
				}
			}
		}
	}
}

// RESIL-003: standalone backup examples used to write the tenant Postgres dump
// directly to disk, then rely on later docs/drills to seal a copy. That leaves a
// raw multi-tenant database artifact on the backups volume. Pin the literal
// shipped artifacts to the safe shape: sealed .dump.pbk by default, and the old
// plaintext .dump path only behind an exact break-glass acknowledgment.
func TestStandalonePostgresBackupsAreSealedOrBreakGlass(t *testing.T) {
	for _, rel := range []string{
		"scripts/backup_postgres.sh",
		"deploy/backup/compose-backup.yml",
		"deploy/backup/k8s-cronjob-postgres.yaml",
		"deploy/helm/probectl/templates/backup-cronjobs.yaml",
	} {
		body := readArtifact(t, rel)
		assertNoBadBackupFlags(t, rel, body)
		stripped := stripComments(body)
		for _, want := range []struct{ substr, why string }{
			{"backup-seal", "the default Postgres backup path must stream through the envelope sealer"},
			{".dump.pbk", "the default Postgres backup artifact must be sealed, not plaintext"},
			{"PROBECTL_PLAINTEXT_BACKUP_ACK", "plaintext must require an explicit break-glass acknowledgment"},
			{"allow-plaintext-tenant-backup", "the acknowledgment value must be exact and searchable"},
		} {
			if !strings.Contains(stripped, want.substr) {
				t.Errorf("%s: missing %q — %s (RESIL-003)", rel, want.substr, want.why)
			}
		}
	}
}

// TestBackupFlagSetIsStdinStdoutOnly pins the CLI contract the recipes depend on:
// backup-seal/open accept only -key-file/-key-id and otherwise read stdin/write
// stdout. If someone ADDS --in/--out to backup.go in future, this stays green —
// but the guards above would then need updating, which is the intended coupling.
func TestBackupFlagSetIsStdinStdoutOnly(t *testing.T) {
	src := readArtifact(t, "cmd/probectl-control/backup.go")
	for _, want := range []string{`fs.String("key-file"`, `fs.String("key-id"`} {
		if !strings.Contains(src, want) {
			t.Errorf("backup.go: expected flag definition %q (CLI contract changed?)", want)
		}
	}
	for _, forbidden := range []string{`fs.String("in"`, `fs.String("out"`} {
		if strings.Contains(src, forbidden) {
			t.Errorf("backup.go: defines %q — update the restore Job / PITR recipe guards to match", forbidden)
		}
	}
}

// Production ClickHouse has no plaintext listener. Exercise the shipped shell
// entrypoints and intercept the database invocation, rather than inspecting
// comments that might describe flags the commands never pass.
func TestClickHouseBackupRestoreTLSArguments(t *testing.T) {
	for _, script := range []string{"backup_clickhouse.sh", "restore_clickhouse.sh"} {
		t.Run(script, func(t *testing.T) {
			dir := t.TempDir()
			docker := `#!/bin/sh
case " $* " in
 *" clickhouse-client "*) printf '%s\n' "$@" > "$QA_CH_ARGS"; exit 88;;
esac
exit 0
`
			for name, body := range map[string]string{"docker": docker, "sha256sum": "#!/bin/sh\nexit 0\n"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			artifact := filepath.Join(dir, "restore.zip")
			for _, name := range []string{artifact, artifact + ".sha256"} {
				if err := os.WriteFile(name, []byte("transport fixture"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			arg := filepath.Join(dir, "out")
			if script == "restore_clickhouse.sh" {
				arg = artifact
			}
			log := filepath.Join(dir, "args")
			cmd := exec.Command("bash", filepath.Join(repoRoot(t), "scripts", script), arg)
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "QA_CH_ARGS="+log, "CH_SECURE=true", "CH_HOST=clickhouse", "CH_PORT=9440", "CH_USER=qa_admin", "CH_PASSWORD=", "PROBECTL_CLICKHOUSE_BACKUP_ACK=encrypted-clickhouse-backup-target", "PROBECTL_CLICKHOUSE_RESTORE_ACK=accept-unsealed-clickhouse-artifact")
			if out, err := cmd.CombinedOutput(); err == nil {
				t.Fatalf("expected intercepted client exit, got success: %s", out)
			}
			raw, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			args := strings.Split(strings.TrimSpace(string(raw)), "\n")
			for _, flag := range []string{"--secure", "--host", "clickhouse", "--port", "9440"} {
				if !slices.Contains(args, flag) {
					t.Errorf("TLS database invocation missing %q: %q", flag, args)
				}
			}
		})
	}
}

// The restore artifact's basename crosses into a root container command and
// ClickHouse File(...). Neither a checksum nor an authenticated backup envelope
// authenticates the name the operator supplies on the host.
func TestRestoreClickHouseRejectsCommandBearingInputs(t *testing.T) {
	script := filepath.Join(repoRoot(t), "scripts", "restore_clickhouse.sh")
	for _, tc := range []struct {
		name     string
		filename string
		database string
		wantErr  bool
	}{
		{name: "valid artifact", filename: "valid.zip", database: "probectl"},
		{name: "valid sealed artifact", filename: "valid.zip.pbk", database: "probectl"},
		{name: "shell syntax in basename", filename: "backup'; touch PWNED; echo '.zip", database: "probectl", wantErr: true},
		{name: "SQL syntax in database", filename: "valid.zip", database: "probectl; DROP DATABASE other", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			artifact := filepath.Join(dir, tc.filename)
			if err := os.WriteFile(artifact, []byte("local fixture"), 0o600); err != nil {
				t.Fatal(err)
			}
			sum := exec.Command("sha256sum", tc.filename)
			sum.Dir = dir
			checksum, err := sum.Output()
			if err != nil {
				t.Fatalf("compute fixture checksum: %v", err)
			}
			if err := os.WriteFile(artifact+".sha256", checksum, 0o600); err != nil {
				t.Fatal(err)
			}
			docker := "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$QA_DOCKER_LOG\"\n"
			if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(docker), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "backup-open-stub"), []byte("#!/bin/sh\ncat\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			log := filepath.Join(dir, "docker-args")
			cmd := exec.Command("bash", script, artifact)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "QA_DOCKER_LOG="+log, "CH_DB="+tc.database, "CH_PASSWORD=fixture-only", "PROBECTL_CONTROL_BIN="+filepath.Join(dir, "backup-open-stub"), "PROBECTL_ENVELOPE_KEY=fixture-only", "PROBECTL_CLICKHOUSE_RESTORE_ACK=accept-unsealed-clickhouse-artifact")
			out, err := cmd.CombinedOutput()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("unsafe restore input was accepted: %s", out)
				}
				if _, statErr := os.Stat(log); statErr == nil {
					t.Fatalf("unsafe input reached docker before refusal: %s", out)
				}
				return
			}
			if err != nil {
				t.Fatalf("valid restore fixture failed: %v: %s", err, out)
			}
			args, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(args), "chmod a+r \"$1\"") || !strings.Contains(string(args), "/backups/restore-valid.zip") {
				t.Fatalf("root chmod must receive the artifact as data, not shell source: %s", args)
			}
		})
	}
}

func TestRestoreClickHouseRawRequiresExplicitAcknowledgment(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "raw.zip")
	if err := os.WriteFile(artifact, []byte("unsealed fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := exec.Command("sha256sum", filepath.Base(artifact))
	sum.Dir = dir
	checksum, err := sum.Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artifact+".sha256", checksum, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$QA_DOCKER_LOG\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, ack string
		allow     bool
	}{
		{name: "missing"},
		{name: "wrong", ack: "yes"},
		{name: "explicit", ack: "accept-unsealed-clickhouse-artifact", allow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := filepath.Join(dir, "docker-"+tc.name)
			cmd := exec.Command("bash", filepath.Join(repoRoot(t), "scripts", "restore_clickhouse.sh"), artifact)
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"QA_DOCKER_LOG="+log, "CH_PASSWORD=fixture-only", "PROBECTL_CLICKHOUSE_RESTORE_ACK="+tc.ack)
			out, err := cmd.CombinedOutput()
			if !tc.allow {
				if err == nil {
					t.Fatalf("raw restore without exact acknowledgment succeeded: %s", out)
				}
				if _, statErr := os.Stat(log); !os.IsNotExist(statErr) {
					t.Fatalf("raw restore reached Docker before refusal: %v; %s", statErr, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("acknowledged raw restore failed: %v: %s", err, out)
			}
			args, err := os.ReadFile(log)
			if err != nil || !strings.Contains(string(args), "DROP DATABASE") {
				t.Fatalf("acknowledged raw restore did not reach database stub: %v; %s", err, args)
			}
		})
	}
}
