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
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// traceEvent answers like the kernel does for the perf events of one trace event: it keeps one list of
// programs for all CPUs, and refuses a program that is in it.
type traceEvent struct {
	programs []int
	calls    []string
	refuse   func(fd int, request uint) error
}

func (e *traceEvent) ioctl(fd int, request uint, value int) error {
	e.calls = append(e.calls, fmt.Sprintf("%d/%d/%d", fd, request, value))
	if e.refuse != nil {
		if err := e.refuse(fd, request); err != nil {
			return err
		}
	}
	if request == unix.PERF_EVENT_IOC_SET_BPF {
		if slices.Contains(e.programs, value) {
			return unix.EEXIST
		}
		e.programs = append(e.programs, value)
	}
	return nil
}

// TestTracefsSetsTheProgramOnceAndEnablesEveryCPU: the program was set again for every CPU, which the kernel
// refuses, so that a node with more than one CPU never captured what its tenant had consented to (DPR-1130).
func TestTracefsSetsTheProgramOnceAndEnablesEveryCPU(t *testing.T) {
	fds, cpus := []int{11, 13, 17}, []int{0, 2, 3}
	event := &traceEvent{}
	if err := activatePerfEvents(fds, cpus, 9, event.ioctl); err != nil {
		t.Fatal(err)
	}
	want := []string{
		fmt.Sprintf("11/%d/9", unix.PERF_EVENT_IOC_SET_BPF),
		fmt.Sprintf("11/%d/0", unix.PERF_EVENT_IOC_ENABLE),
		fmt.Sprintf("13/%d/0", unix.PERF_EVENT_IOC_ENABLE),
		fmt.Sprintf("17/%d/0", unix.PERF_EVENT_IOC_ENABLE),
	}
	if !slices.Equal(event.calls, want) {
		t.Fatalf("perf attachment sequence %v, want %v", event.calls, want)
	}

	denied := errors.New("injected refusal")
	for name, tc := range map[string]struct {
		request uint
		fd      int
		calls   int
		says    string
	}{
		"the program":  {unix.PERF_EVENT_IOC_SET_BPF, 11, 1, "set BPF on CPU 0"},
		"a middle CPU": {unix.PERF_EVENT_IOC_ENABLE, 13, 3, "enable CPU 2"},
	} {
		event := &traceEvent{refuse: func(fd int, request uint) error {
			if fd == tc.fd && request == tc.request {
				return denied
			}
			return nil
		}}
		err := activatePerfEvents(fds, cpus, 9, event.ioctl)
		if !errors.Is(err, denied) || !strings.Contains(err.Error(), tc.says) || len(event.calls) != tc.calls {
			t.Errorf("refusing %s: calls=%v err=%v", name, event.calls, err)
		}
	}
	if err := activatePerfEvents(nil, nil, 9, event.ioctl); err == nil {
		t.Error("a program without any perf event counts as attached")
	}
}
