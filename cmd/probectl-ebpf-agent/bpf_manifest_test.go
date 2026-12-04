// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build !ebpf

package main

import (
	"bytes"
	"strings"
	"testing"
)

// A build without the eBPF loader links no BPF object, so bpf-manifest must
// fail and print nothing: an empty manifest is never reported as a clean one.
func TestBPFManifestRefusesABuildWithoutObjects(t *testing.T) {
	var out bytes.Buffer
	err := runBPFManifest(&out)
	if err == nil || !strings.Contains(err.Error(), "links no BPF object") {
		t.Fatalf("runBPFManifest on a fixture-only build: err = %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("a fixture-only build printed a manifest: %q", out.String())
	}
}
