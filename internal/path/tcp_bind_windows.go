// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build windows

package path

import "syscall"

func bindTCPProbeSocket(fd uintptr, sourcePort uint16) (syscall.Sockaddr, error) {
	handle := syscall.Handle(fd)
	if err := syscall.Bind(handle, &syscall.SockaddrInet4{Port: int(sourcePort)}); err != nil {
		return nil, err
	}
	return syscall.Getsockname(handle)
}
