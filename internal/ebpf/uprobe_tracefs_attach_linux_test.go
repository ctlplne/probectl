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
	"testing"

	"golang.org/x/sys/unix"
)

func TestTracefsSetsAllCPUProgramsBeforeEnabling(t *testing.T) {
	var calls []string
	ioctl := func(fd int, request uint, value int) error {
		calls = append(calls, fmt.Sprintf("%d/%d/%d", fd, request, value))
		return nil
	}
	if err := activatePerfEvents([]int{11, 13}, []int{0, 2}, 9, ioctl); err != nil {
		t.Fatal(err)
	}
	want := []string{
		fmt.Sprintf("11/%d/9", unix.PERF_EVENT_IOC_SET_BPF),
		fmt.Sprintf("13/%d/9", unix.PERF_EVENT_IOC_SET_BPF),
		fmt.Sprintf("11/%d/0", unix.PERF_EVENT_IOC_ENABLE),
		fmt.Sprintf("13/%d/0", unix.PERF_EVENT_IOC_ENABLE),
	}
	if !slices.Equal(calls, want) {
		t.Fatalf("perf attachment sequence %v, want %v", calls, want)
	}
	denied := errors.New("injected CPU 2 refusal")
	calls = nil
	err := activatePerfEvents([]int{11, 13}, []int{0, 2}, 9, func(fd int, request uint, value int) error {
		calls = append(calls, fmt.Sprintf("%d/%d", fd, request))
		if fd == 13 && request == unix.PERF_EVENT_IOC_SET_BPF {
			return denied
		}
		return nil
	})
	if !errors.Is(err, denied) || len(calls) != 2 {
		t.Fatalf("partial program attach did not stop before enable: calls=%v err=%v", calls, err)
	}
}
