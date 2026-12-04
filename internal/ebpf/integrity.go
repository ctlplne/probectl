// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"sort"

	"github.com/ctlplne/probectl/internal/crypto"
)

// BPF object integrity (U-014): the compiled BPF objects are embedded into
// the agent at `make ebpf-agent` time, and so is a SHA-256 manifest of them
// (bpf_digests_ebpf.go, written by internal/ebpf/gendigests right after
// bpf2go). Before anything is handed to the kernel, the embedded bytes must
// match the manifest — an object that mismatches REFUSES to load (the
// kernel never sees it) and the failure is loud (error + the agent's
// attach-failure metric). An empty manifest entry also refuses: integrity is
// never silently skipped for a known program.
//
// Be precise about what this proves: the manifest is produced by the SAME
// build from the SAME bytes, so this check proves generator freshness and
// binary self-consistency — an object swapped or corrupted relative to its
// own build's manifest, or a manifest left stale by an un-run generator. It
// is NOT the artifact tamper control: an attacker who rebuilds gets a
// matching manifest. Tamper protection for the shipped artifact is the
// cosign release signature, which covers objects + manifest + binary
// together (docs/ebpf-agent.md, "Trust boundary").

// ErrObjectTampered wraps every integrity failure so callers/tests can
// identify the class.
type errObjectTampered struct{ msg string }

func (e errObjectTampered) Error() string { return e.msg }

// isTampered reports whether err is a BPF-object integrity failure.
func isTampered(err error) bool {
	_, ok := err.(errObjectTampered)
	return ok
}

// ObjectDigest returns the lowercase hex SHA-256 of a BPF object. Hashing
// routes through internal/crypto (guardrail 3 — FIPS-swappable).
func ObjectDigest(obj []byte) string {
	return hex.EncodeToString(crypto.Hash(obj))
}

// verifyObjectDigest checks obj against the build-time manifest digest for
// name. It fails closed: a missing/empty expected digest is a refusal, not a
// skip — the manifest must cover every program the build embeds.
func verifyObjectDigest(name string, obj []byte, wantHex string) error {
	if wantHex == "" {
		return errObjectTampered{fmt.Sprintf(
			"ebpf: no build-time digest for BPF object %q — refusing to load (regenerate with `make ebpf-agent`; U-014)", name)}
	}
	if got := ObjectDigest(obj); got != wantHex {
		return errObjectTampered{fmt.Sprintf(
			"ebpf: BPF object %q digest mismatch (got %s, manifest %s) — object tampered or stale; refusing kernel load (U-014)",
			name, got, wantHex)}
	}
	return nil
}

// ObjectIntegrity is one row of the build-time manifest beside the digest of
// the object bytes actually linked into this binary. Embedded is empty for a
// manifest row whose object this architecture does not link (the per-arch TLS
// object of the other architecture).
type ObjectIntegrity struct {
	Name     string `json:"name"`
	Manifest string `json:"manifest_sha256"`
	Embedded string `json:"embedded_sha256"`
}

// objectIntegrity joins a manifest with the linked objects, sorted by name. A
// linked object the manifest does not cover is reported with an empty Manifest
// so a reader sees the refusal the loader would make.
func objectIntegrity(manifest map[string]string, linked map[string][]byte) []ObjectIntegrity {
	names := make([]string, 0, len(manifest)+len(linked))
	for name := range manifest {
		names = append(names, name)
	}
	for name := range linked {
		if _, ok := manifest[name]; !ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]ObjectIntegrity, 0, len(names))
	for _, name := range names {
		row := ObjectIntegrity{Name: name, Manifest: manifest[name]}
		if obj, ok := linked[name]; ok {
			row.Embedded = ObjectDigest(obj)
		}
		out = append(out, row)
	}
	return out
}

// loadedObjectLogMessage is the one line an agent writes for each BPF object it
// hands to the kernel. The release integrity proof reads it
// (scripts/release_ebpf_integrity.sh), so the text is part of that contract.
const loadedObjectLogMessage = "ebpf BPF object matched the build manifest and was handed to the kernel"

// logLoadedObject records which object bytes the kernel was given, by digest.
func logLoadedObject(log *slog.Logger, name string, obj []byte) {
	log.Info(loadedObjectLogMessage, "object", name, "sha256", ObjectDigest(obj))
}
