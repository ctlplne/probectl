// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build linux

package path

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// ttlControl returns a net.Dialer.Control that sets the IP TTL on the socket
// before connect, so a TCP-mode probe's SYN carries the trace TTL.
func ttlControl(ttl int) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, rc syscall.RawConn) error {
		var sockErr error
		if err := rc.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return fmt.Errorf("set IP_TTL: %w", sockErr)
		}
		return nil
	}
}
