// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build linux && ebpf

package ebpf

import (
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"
)

func TestScopedTLSLibraryRetriesAfterTransientAttachFailure(t *testing.T) {
	s := &liveL7Source{
		scopedLibs: map[string]struct{}{},
		log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	lib := mappedTLSLibrary{Path: "/proc/10/root/usr/lib/libssl.so.3", InContainer: "/usr/lib/libssl.so.3", Dev: "08:01", Ino: 44}
	attempts := 0
	attach := func(tlsProbeLibrary) error {
		attempts++
		if attempts == 1 {
			return errors.New("transient attach failure")
		}
		return nil
	}
	now := time.Unix(100, 0)
	s.attachScopedLibrariesFound([]mappedTLSLibrary{lib}, now, attach)
	if attempts != 1 || len(s.scopedLibs) != 0 || s.ScopedAttachFailures() != 1 {
		t.Fatalf("failed attach was marked successful: attempts=%d attached=%d failures=%d", attempts, len(s.scopedLibs), s.ScopedAttachFailures())
	}
	s.attachScopedLibrariesFound([]mappedTLSLibrary{lib}, now.Add(9*time.Second), attach)
	if attempts != 1 {
		t.Fatalf("retried before backoff elapsed: attempts=%d", attempts)
	}
	s.attachScopedLibrariesFound([]mappedTLSLibrary{lib}, now.Add(10*time.Second), attach)
	s.attachScopedLibrariesFound([]mappedTLSLibrary{lib}, now.Add(11*time.Second), attach)
	if attempts != 2 || len(s.scopedLibs) != 1 {
		t.Fatalf("transient attach failure was not retried: attempts=%d attached=%d", attempts, len(s.scopedLibs))
	}
}

func TestScopedTLSLibraryRetryStatePrunedAfterMappingDisappears(t *testing.T) {
	s := &liveL7Source{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	lib := mappedTLSLibrary{Path: "/proc/10/root/usr/lib/libssl.so.3", InContainer: "/usr/lib/libssl.so.3", Dev: "08:01", Ino: 44}
	now := time.Unix(100, 0)
	attempts := 0
	attach := func(tlsProbeLibrary) error {
		attempts++
		return errors.New("permanent attach failure")
	}
	s.attachScopedLibrariesFound([]mappedTLSLibrary{lib}, now, attach)
	s.attachScopedLibrariesFound([]mappedTLSLibrary{lib}, now.Add(10*time.Second), attach)
	if attempts != 2 || len(s.scopedRetry) != 1 || s.ScopedAttachFailures() != 2 {
		t.Fatalf("failed attaches were not counted: attempts=%d retries=%d failures=%d", attempts, len(s.scopedRetry), s.ScopedAttachFailures())
	}
	s.attachScopedLibrariesFound(nil, now.Add(11*time.Second), attach)
	if len(s.scopedRetry) != 0 {
		t.Fatalf("retry state was retained after mapping disappeared: %d", len(s.scopedRetry))
	}
	s.attachScopedLibrariesFound([]mappedTLSLibrary{lib}, now.Add(12*time.Second), attach)
	if attempts != 3 {
		t.Fatalf("reappeared mapping was not retried: attempts=%d", attempts)
	}
}
