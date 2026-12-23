// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package publicdata

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// FullTableMemory is what the server needs before it may read a full table of the
// internet's routes or signed origins. Reading one takes about 450 MB at its peak.
const FullTableMemory = 1 << 30

// memoryLimitFiles are where Linux tells a container how much memory it may use.
var memoryLimitFiles = []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"}

// RoomForFullTables says why a full table would not fit into this server's memory limit.
// Without the check, turning the source on would get the whole server killed, over and
// over. A server without a limit has room.
func RoomForFullTables() error { return roomFor(FullTableMemory, memoryLimitFiles) }

func roomFor(need int64, files []string) error {
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		limit, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil { // "max": no limit
			return nil
		}
		if limit < need {
			return fmt.Errorf("this needs %d MB of memory, and the server may use only %d MB: raise the memory limit of the control plane first", need>>20, limit>>20)
		}
		return nil
	}
	return nil
}
