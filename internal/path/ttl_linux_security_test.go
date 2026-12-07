// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build linux

package path

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestTTLControlReportsSocketOptionFailureBeforeConnect(t *testing.T) {
	// Linux rejects an IP_TTL above 255. The probe must report that failure,
	// rather than continuing with the socket's default TTL and inventing a
	// trace hop. Loopback port 9 is never treated as a successful probe.
	dialer := net.Dialer{Timeout: time.Second, Control: ttlControl(256)}
	conn, err := dialer.Dial("tcp4", "127.0.0.1:9")
	if conn != nil {
		_ = conn.Close()
	}
	if !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("invalid IP_TTL error = %v, want EINVAL before connect", err)
	}
}
