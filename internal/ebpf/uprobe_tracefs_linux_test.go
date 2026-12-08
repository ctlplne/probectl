// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build linux

package ebpf

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestParseOnlineCPUsKeepsSparseHostCPUSet(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  []int
	}{
		{"0", []int{0}},
		{"0-2,4,7-8\n", []int{0, 1, 2, 4, 7, 8}},
	} {
		got, err := parseOnlineCPUs(tc.input)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Fatalf("online CPUs %q = %v, %v; want %v", tc.input, got, err, tc.want)
		}
	}
	for _, input := range []string{"", "0-", "3-1", "0,0", "0-2,2", "-1", "0-70000", "0,,2", "0-9223372036854775807"} {
		if _, err := parseOnlineCPUs(input); err == nil {
			t.Errorf("invalid online CPU list %q accepted", input)
		}
	}
}

func TestUprobeOpensEveryCPUAndRollsBackPartialFailure(t *testing.T) {
	openFake := func(cpu int) (int, error) {
		return unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	}
	att := &uprobeAttachment{}
	var opened []int
	if err := att.openOnCPUs([]int{0, 2, 7}, func(cpu int) (int, error) {
		opened = append(opened, cpu)
		return openFake(cpu)
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(opened, []int{0, 2, 7}) || len(att.perfFDs) != 3 {
		t.Fatalf("opened CPUs %v with %d descriptors", opened, len(att.perfFDs))
	}
	fds := slices.Clone(att.perfFDs)
	if err := att.Close(); err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
			t.Fatalf("perf fd %d remained open: %v", fd, err)
		}
	}

	event := filepath.Join(t.TempDir(), "uprobe_events")
	if err := os.WriteFile(event, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	partial := &uprobeAttachment{eventsPath: event, group: "probectl-test", name: "fixture"}
	var firstFD int
	err := partial.openOnCPUs([]int{0, 2}, func(cpu int) (int, error) {
		if cpu == 2 {
			return -1, unix.EPERM
		}
		fd, openErr := openFake(cpu)
		if openErr != nil {
			return -1, openErr
		}
		firstFD = fd
		return fd, nil
	})
	if err == nil || !errors.Is(err, unix.EPERM) {
		t.Fatalf("partial CPU attachment did not fail closed: %v", err)
	}
	if _, err := unix.FcntlInt(uintptr(firstFD), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("partial perf fd remained open: %v", err)
	}
	data, err := os.ReadFile(event)
	if err != nil || string(data) != "-:probectl-test/fixture\n" {
		t.Fatalf("partial tracefs event cleanup = %q, %v", data, err)
	}
}

func TestUprobeCloseRetainsFailedEventRemovalForRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent", "uprobe_events")
	att := &uprobeAttachment{eventsPath: path, group: "probectl-test", name: "fixture"}
	if err := att.Close(); err == nil {
		t.Fatal("missing event path must fail removal")
	}
	if att.eventsPath != path {
		t.Fatalf("failed removal lost retry path: %q", att.eventsPath)
	}
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := att.Close(); err != nil {
		t.Fatalf("retry removal: %v", err)
	}
	if att.eventsPath != "" {
		t.Fatalf("successful removal retained retry path: %q", att.eventsPath)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(data), "-:probectl-test/fixture\n"; got != want {
		t.Fatalf("removal command = %q, want %q", got, want)
	}
}

// The tracefs command format is unforgiving and its failure mode is a bare
// EINVAL from write(2), which names nothing. These cases are the ones that
// produce that errno on a real kernel.
func TestUprobeEventLine(t *testing.T) {
	line, err := uprobeEventLine(false, "probectl", "SSL_write_ab12cd", "/usr/lib/x86_64-linux-gnu/libssl.so.3", 0x3b8f0)
	if err != nil {
		t.Fatalf("entry probe: %v", err)
	}
	if want := "p:probectl/SSL_write_ab12cd /usr/lib/x86_64-linux-gnu/libssl.so.3:0x3b8f0\n"; line != want {
		t.Errorf("entry probe line =\n  %q\nwant\n  %q", line, want)
	}
	ret, err := uprobeEventLine(true, "probectl", "SSL_read_ab12cd", "/lib/libssl.so.3", 0x10)
	if err != nil {
		t.Fatalf("return probe: %v", err)
	}
	if !strings.HasPrefix(ret, "r:") {
		t.Errorf("a return probe must start with r:, got %q", ret)
	}
}

func TestUprobeEventLineRefusesWhatTheKernelCannotParse(t *testing.T) {
	for _, tc := range []struct {
		name, group, event, path, want string
	}{
		{"a relative path", "probectl", "p1", "lib/libssl.so.3", "must be absolute"},
		{"a path with a space", "probectl", "p1", "/opt/my libs/libssl.so.3", "space, a colon or a newline"},
		{"a path with a colon", "probectl", "p1", "/opt/a:b/libssl.so.3", "space, a colon or a newline"},
		{"a newline in the path", "probectl", "p1", "/lib/libssl.so.3\np:evil/x /bin/sh:0x0", "space, a colon or a newline"},
		{"an empty path", "probectl", "p1", "", "library path is required"},
		{"a slash in the event name", "probectl", "a/b", "/lib/libssl.so.3", "may not contain"},
		{"an empty name", "probectl", "", "/lib/libssl.so.3", "required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := uprobeEventLine(false, tc.group, tc.event, tc.path, 0x10)
			if err == nil {
				t.Fatal("expected a refusal with a sentence, got a line")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not say %q", err, tc.want)
			}
		})
	}
}

// The event name is kernel-global, so it has to be both legal and unique. A
// symbol like "SSL_write@@OPENSSL_3.0.0" is a realistic input.
func TestSanitizeEventName(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"SSL_write", "SSL_write"},
		{"SSL_write@@OPENSSL_3.0.0", "SSL_write__OPENSSL_3_0_0"},
		{"", "probe"},
		{strings.Repeat("x", 80), strings.Repeat("x", 40)},
	} {
		if got := sanitizeEventName(tc.in); got != tc.want {
			t.Errorf("sanitizeEventName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// findTracefs must say what it looked for: "not mounted" sends an operator to
// their container spec, and the two paths tell them what to mount.
func TestFindTracefsNamesWhatItLookedFor(t *testing.T) {
	if _, err := findTracefs(); err != nil {
		for _, want := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing", "mounted"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not mention %q", err, want)
			}
		}
	}
	// When tracefs IS present (a Linux CI host), there is nothing to assert
	// beyond it not lying about it, which the call above already covers.
}
