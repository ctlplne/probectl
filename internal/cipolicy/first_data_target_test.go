// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestFirstDataTargetIsDataAndUnsafeSyntaxStopsBeforeDocker(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"scripts", "deploy/compose", "bin"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "first_data.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "scripts", "first_data.sh"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "deploy/compose", ".env.eval"), []byte("PROBECTL_EVAL_ENVELOPE_KEY=local-test-only\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeDocker := `#!/bin/sh
printf 'called\n' >> "$FAKE_DOCKER_LOG"
case " $* " in
  *" ps --status running --services "*) echo control ;;
  *" --entrypoint curl viewer "*)
    while [ "$#" -gt 0 ]; do
      if [ "$1" = "--data-binary" ]; then shift; printf '%s' "$1" > "$FAKE_PAYLOAD_LOG"; echo '{"id":"first-id"}'; exit 0; fi
      shift
    done
    exit 1 ;;
  *" exec -T control "*) echo pjt_testtoken ;;
  *" URL=/v1/results/latest viewer "*) echo '{"result_id":"r","test_id":"first-id"}' ;;
esac
`
	if err := os.WriteFile(filepath.Join(root, "bin", "docker"), []byte(fakeDocker), 0o700); err != nil {
		t.Fatal(err)
	}
	command := func(target string) (string, error) {
		t.Helper()
		cmd := exec.Command("bash", filepath.Join(root, "scripts", "first_data.sh"))
		cmd.Env = append(os.Environ(),
			"PATH="+filepath.Join(root, "bin")+":"+os.Getenv("PATH"),
			"FAKE_DOCKER_LOG="+filepath.Join(root, "docker.log"),
			"FAKE_PAYLOAD_LOG="+filepath.Join(root, "payload.json"),
			"PROBECTL_FIRST_DATA_TARGET="+target)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	malicious := `https://example.test/';touch /tmp/probectl-audit-marker;#`
	if out, err := command(malicious); err == nil || !strings.Contains(out, "target") {
		t.Fatalf("unsafe target must fail before the stack starts: err=%v output=%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(root, "docker.log")); !os.IsNotExist(err) {
		t.Fatalf("unsafe target reached docker: %v", err)
	}
	target := "https://127.0.0.1:8443/readyz?from=first&ok=1"
	if out, err := command(target); err != nil {
		t.Fatalf("safe target failed through fake Docker: %v\n%s", err, out)
	}
	raw, err = os.ReadFile(filepath.Join(root, "payload.json"))
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Target string            `json:"target"`
		Params map[string]string `json:"params"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("first-data request body is invalid JSON: %v", err)
	}
	if payload.Target != target || payload.Params["allow_private_targets"] != "true" {
		t.Fatalf("first-data request lost target or loopback approval: %+v", payload)
	}
}
