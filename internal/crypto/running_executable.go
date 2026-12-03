// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package crypto

import (
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
)

// RunningExecutableDigest returns "sha256:<64 hex>" of the executable this
// process is running — the value a release's signed checksums list for the
// binary. On Linux it reads the kernel's handle to the running image
// (/proc/self/exe), which keeps naming the started file after an upgrade
// replaces the path. Elsewhere it reads the path the process was started
// from, so call it at start, before anything can replace that file.
func RunningExecutableDigest() (string, error) {
	path := "/proc/self/exe"
	if runtime.GOOS != "linux" {
		resolved, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("resolve running executable: %w", err)
		}
		path = resolved
	}
	image, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open running executable: %w", err)
	}
	defer image.Close()
	sum, err := HashReader(image)
	if err != nil {
		return "", fmt.Errorf("digest running executable: %w", err)
	}
	return "sha256:" + hex.EncodeToString(sum), nil
}
