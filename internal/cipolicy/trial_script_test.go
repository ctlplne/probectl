// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestRemovingTheTrialForgetsItsSampleSenders: the samples' IDs and tokens name rows of the
// trial's database. They used to outlive it in .env.eval, so the next trial reused identities its
// own database had never seen and refused everything the sample routers and laptop sent.
func TestRemovingTheTrialForgetsItsSampleSenders(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "trial.sh"))
	if err != nil {
		t.Fatal(err)
	}
	write("scripts/trial.sh", string(script), 0o700)
	write("bin/docker", "#!/bin/sh\nexit 0\n", 0o700) // answers every question with "fine", and does nothing
	kept := []string{"PROBECTL_EVAL_ENVELOPE_KEY='key'", "PROBECTL_TRIAL_PASSWORD='password'", "PROBECTL_TRIAL_SNMP_COMMUNITY='community'"}
	gone := []string{"PROBECTL_TRIAL_FLOW_ID='id'", "PROBECTL_TRIAL_DEVICE_ID='id'", "PROBECTL_TRIAL_LAPTOP_ID='id'",
		"PROBECTL_TRIAL_OTLP_TOKEN='token'", "PROBECTL_TRIAL_FLOW_TOKEN='token'", "PROBECTL_TRIAL_DEVICE_TOKEN='token'"}
	const env = "deploy/compose/.env.eval"
	write(env, strings.Join(append(append([]string{}, kept...), gone...), "\n")+"\n", 0o600)

	cmd := exec.Command("bash", filepath.Join(root, "scripts", "trial.sh"), "down")
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(root, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("trial.sh down: %v\n%s", err, out)
	}
	after, err := os.ReadFile(filepath.Join(root, env))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(after), strings.Join(kept, "\n")+"\n"; got != want {
		t.Fatalf("after down the file holds\n%s\nwant\n%s", got, want)
	}
	info, err := os.Stat(filepath.Join(root, env))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the file with the trial's secrets must stay private to its owner: %v %v", info.Mode(), err)
	}
}
