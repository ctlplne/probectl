// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"os"
	"path/filepath"
	"strings"
)

// initialPIDNamespace is the PID namespace that the kernel itself starts in, as
// /proc names it (PROC_PID_INIT_INO).
const initialPIDNamespace = "pid:[4026531836]"

// kernelProcessNumbers says whether the process numbers under procRoot are the
// ones that a BPF program sees. They are on a host, and in a pod that shares the
// host's PID namespace. They are not in a pod with numbers of its own, nor on a
// node that is a container itself (kind, k3d), whatever the pod asks for: there
// the same number means another process (DPR-1309). What cannot be told counts
// as no, because a number that means another process is worse than none.
func kernelProcessNumbers(procRoot string) bool {
	if procRoot == "" {
		procRoot = "/proc"
	}
	// Kernel threads live in the first namespace only, and their parent is always number 2.
	if name, err := os.ReadFile(filepath.Join(procRoot, "2", "comm")); err == nil && strings.TrimSpace(string(name)) == "kthreadd" {
		return true
	}
	// A host can hide the processes of other users from the agent (hidepid).
	own, err := os.Readlink(filepath.Join(procRoot, "self", "ns", "pid"))
	return err == nil && own == initialPIDNamespace
}
