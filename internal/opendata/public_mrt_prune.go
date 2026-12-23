// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Prune removes a collector's archives from before the given clock. Only what the control
// plane downloads by itself is pruned; an operator who fills the cache by hand keeps it.
func (cache *PublicMRTCache) Prune(source, collector string, before time.Time) error {
	cache.writer.Lock()
	defer cache.writer.Unlock()
	entries, err := os.ReadDir(cache.directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var failed error
	for _, entry := range entries {
		for _, kind := range []PublicMRTArchiveKind{PublicMRTBaseline, PublicMRTUpdates} {
			clock, ours := strings.CutPrefix(entry.Name(), source+"-"+collector+"-"+string(kind)+"-")
			if !ours {
				continue
			}
			if at, err := time.Parse("20060102T1504Z", clock); err == nil && at.Before(before) {
				failed = errors.Join(failed, os.RemoveAll(filepath.Join(cache.directory, entry.Name())))
			}
		}
	}
	return failed
}
