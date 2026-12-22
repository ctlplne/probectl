// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/config"
)

// An operator who migrates or exports the agent CA from a workstation has the
// database URL and nothing else of the server's environment.
func TestOneShotCommandsNeedOnlyWhatTheyUse(t *testing.T) {
	t.Setenv("PROBECTL_ENVELOPE_KEY", "")
	getenv := func(key string) string {
		if key == "PROBECTL_DATABASE_URL" {
			return "postgres://probectl@db.example.test:5432/probectl?sslmode=verify-full"
		}
		return ""
	}
	for _, tc := range []struct {
		args            []string
		config, secrets bool
	}{
		{[]string{"migrate"}, true, true},
		{[]string{"agent-ca", "export", "-"}, true, true},
		{[]string{"agent-ca", "init"}, true, false}, // it seals the issuing key
		{[]string{"enroll-token"}, true, false},
		{[]string{"serve"}, false, false},
		{[]string{"mcp-stdio"}, false, false},
	} {
		cfg, err := loadCommandConfig(tc.args[0], getenv)
		if (err == nil) != tc.config {
			t.Errorf("%v: load config: %v", tc.args, err)
		}
		if err != nil {
			if !strings.Contains(err.Error(), "PROBECTL_SESSION_HMAC_KEY") {
				t.Errorf("%v: refused for another reason: %v", tc.args, err)
			}
			cfg = &config.Config{}
		}
		cfg.EnvelopeKeyFile = "" // the default path belongs to the shipped image
		resolver, _, err := setupCommandSecrets(tc.args[0], tc.args, cfg)
		if resolver != nil {
			resolver.Close()
		}
		if (err == nil) != tc.secrets {
			t.Errorf("%v: secrets: %v", tc.args, err)
		}
	}
}
