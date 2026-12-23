// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"strings"
	"testing"
)

// The container's own file system is read-only, so what the control plane downloads needs a
// volume, on every install and also on one upgraded with the values of an earlier chart.
func TestHelmGivesPublicDataAVolume(t *testing.T) {
	requireOrSkipHelm(t)
	render := func(template string, flags ...string) string {
		t.Helper()
		out, err := renderHelmAgentListener(t, template, flags...)
		if err != nil {
			t.Fatalf("render: %v\n%s", err, out)
		}
		return out
	}
	const directory = "/var/cache/probectl/public-data"
	if out := render("templates/configmap.yaml"); !strings.Contains(out, "PROBECTL_PUBLIC_DATA_DIR: "+directory) {
		t.Error("the control plane is not told where to keep public data")
	}
	for name, tc := range map[string]struct{ flags, wants []string }{
		"by default":        {nil, []string{`sizeLimit: "2Gi"`}},
		"with older values": {[]string{"--set-json", "control.publicData=null"}, []string{`sizeLimit: "2Gi"`}},
		"with a claim":      {[]string{"--set", "control.publicData.existingClaim=tables"}, []string{`claimName: "tables"`}},
	} {
		out := render("templates/deployment.yaml", tc.flags...)
		for _, want := range append(tc.wants, "mountPath: "+directory, "- name: public-data") {
			if !strings.Contains(out, want) {
				t.Errorf("%s: the Deployment lacks %q", name, want)
			}
		}
	}
	if out, err := renderHelmAgentListener(t, "templates/configmap.yaml", "--set-string", "control.extraEnv.PROBECTL_PUBLIC_DATA_DIR=/tmp"); err == nil {
		t.Errorf("the chart let the folder be moved away from its volume:\n%s", out)
	}
}
