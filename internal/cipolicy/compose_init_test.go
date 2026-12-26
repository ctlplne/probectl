// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

// Docker ends a health check that runs out of time, and what its shell had started goes on as a child of process 1. If
// that is the server itself, it has to deal with a stranger. Postgres read the exit code 2 of pg_isready ("no answer") as
// a crash of its own and restarted with all its connections, up to four times in 25 minutes on a busy computer. Others
// keep the remains until they may start nothing more.
func TestAServerWithAShellHealthCheckIsNotProcessOne(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repoRoot(t), "deploy", "compose", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	checked, postgres := 0, 0
	for _, file := range files {
		var doc struct {
			Services map[string]struct {
				Init        bool `yaml:"init"`
				Healthcheck struct {
					Test yaml.Node `yaml:"test"`
				} `yaml:"healthcheck"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(readRepoFile(t, "deploy", "compose", filepath.Base(file))), &doc); err != nil {
			t.Fatalf("%s: %v", filepath.Base(file), err)
		}
		for name, service := range doc.Services {
			test := service.Healthcheck.Test
			shell := test.Kind == yaml.ScalarNode || test.Kind == yaml.SequenceNode && len(test.Content) > 0 && test.Content[0].Value == "CMD-SHELL"
			if !shell {
				continue
			}
			checked++
			if name == "postgres" {
				postgres++
			}
			if !service.Init {
				t.Errorf("%s: %s needs init: true", filepath.Base(file), name)
			}
		}
	}
	if checked < 10 || postgres < 4 {
		t.Errorf("saw %d shell health checks, %d of them of Postgres; the check has stopped seeing them", checked, postgres)
	}
}
