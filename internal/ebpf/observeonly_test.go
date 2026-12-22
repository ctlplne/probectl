// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestBPFProgramsAreObserveOnly enforces docs/guardrails.md G7-8: the eBPF
// programs may attach only observation hooks and may call only helpers that
// observe. It parses the C sources, so it runs in the default build —
// no kernel, no clang, no -tags ebpf required — and fails the build if a future
// edit smuggles in enforcement.
func TestBPFProgramsAreObserveOnly(t *testing.T) {
	files, err := filepath.Glob("bpf/*.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no bpf/*.bpf.c sources found")
	}

	secRe := regexp.MustCompile(`SEC\("([a-zA-Z0-9_./]+)"\)`)
	// uprobe/uretprobe are observation hooks too (they read args / return values
	// and the plaintext buffer); they alter nothing. iter/ is a BPF iterator: it
	// walks kernel objects (l4flow's seed_listeners reads each task's open
	// sockets once at start, ING-24) and can only emit to its own seq file.
	allowed := []string{"tracepoint/", "kprobe/", "kretprobe/", "uprobe/", "uretprobe/", "raw_tracepoint/", "fentry/", "fexit/", "iter/", "license", ".maps"}
	// The helpers a program may name. The list is closed: every one of these
	// reads the kernel or writes the program's own maps and ring buffers, and a
	// new one fails here until somebody has decided it cannot change traffic, a
	// process or memory. gendigests applies the same rule to the compiled
	// objects, where macros and headers cannot hide a call.
	observers := map[string]bool{
		"bpf_map_lookup_elem": true, "bpf_map_update_elem": true, "bpf_map_delete_elem": true,
		"bpf_ringbuf_reserve": true, "bpf_ringbuf_submit": true, "bpf_ringbuf_discard": true,
		"bpf_get_current_pid_tgid": true, "bpf_get_current_comm": true, "bpf_get_current_cgroup_id": true,
		"bpf_probe_read_user": true, "bpf_probe_read_kernel": true, "bpf_ktime_get_ns": true,
		"bpf_sock_from_file": true, "bpf_ntohs": true, "bpf_ntohl": true,
	}
	helperRe := regexp.MustCompile(`\b(bpf_[a-z0-9_]+)\s*\(`)

	for _, file := range files {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := string(src)

		for _, m := range secRe.FindAllStringSubmatch(text, -1) {
			sec, ok := m[1], false
			for _, p := range allowed {
				if sec == strings.TrimSuffix(p, "/") || strings.HasPrefix(sec, p) {
					ok = true
					break
				}
			}
			if !ok {
				t.Errorf("%s: SEC(%q) is not an allowed observe-only program type", file, sec)
			}
		}

		for _, m := range helperRe.FindAllStringSubmatch(text, -1) {
			if !observers[m[1]] {
				t.Errorf("%s: calls %s, which is not on the observe-only list (docs/guardrails.md G7-8)", file, m[1])
			}
		}
	}
}
