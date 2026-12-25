// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build linux && ebpf

package ebpf

import (
	"errors"
	"fmt"

	cebpf "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// The half of the tracefs uprobe path that needs a loaded BPF program.
//
// Split out of uprobe_tracefs_linux.go because its ONLY consumer —
// source_live_l7_linux.go — is `linux && ebpf` while that file is plain
// `linux`. The mismatch was not cosmetic: in a plain-linux build these symbols
// compiled with nothing able to reach them, and golangci-lint on a Linux host
// correctly reported attachUprobeViaTracefs and the two mechanism constants as
// unused. It was invisible on a macOS developer machine, where every _linux.go
// file is excluded from the build and therefore from the linter too, so the
// whole class of Linux-only lint findings cannot be seen there at all.
//
// The pure helpers it calls — findTracefs, uprobeEventLine, readTraceEventID,
// sanitizeEventName — deliberately stay at plain `linux` with their tests, so
// they keep being exercised by the ordinary test-go job rather than only inside
// the kernel matrix.

// The two ways a uprobe can end up attached, reported so an operator can see
// which one a node needed rather than inferring it.
const (
	attachViaLibrary = "cilium-ebpf"
	attachViaTracefs = "tracefs"
)

// attachUprobeViaTracefs registers a uprobe on symbol in libPath and attaches
// prog to it. ret selects a return probe.
func attachUprobeViaTracefs(libPath, symbol string, prog *cebpf.Program, ret bool) (*uprobeAttachment, error) {
	if prog == nil {
		return nil, errors.New("uprobe: program is nil")
	}
	att, err := openUprobePerfEvent(libPath, symbol, ret)
	if err != nil {
		return nil, err
	}
	if err := activatePerfEvents(att.perfFDs, att.cpus, prog.FD(), unix.IoctlSetInt); err != nil {
		_ = att.Close()
		return nil, fmt.Errorf("uprobe: attach program to %s/%s: %w", att.group, att.name, err)
	}
	return att, nil
}

// activatePerfEvents has the program run on every CPU. The kernel keeps the programs of a trace event in one
// list that all CPUs share, not one for each perf event: the program is set through the first descriptor, and
// the kernel refuses the same program a second time with EEXIST. Switching on is per CPU, and comes after the
// program. A failed ioctl leaves cleanup to the caller, which closes every descriptor and the event.
func activatePerfEvents(fds, cpus []int, programFD int, ioctl func(int, uint, int) error) error {
	if len(fds) == 0 {
		return errors.New("no perf event to set the program on")
	}
	if err := ioctl(fds[0], unix.PERF_EVENT_IOC_SET_BPF, programFD); err != nil {
		return fmt.Errorf("set BPF on CPU %d: %w", cpus[0], err)
	}
	for i, fd := range fds {
		if err := ioctl(fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
			return fmt.Errorf("enable CPU %d: %w", cpus[i], err)
		}
	}
	return nil
}
