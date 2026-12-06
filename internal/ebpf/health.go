// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const (
	DefaultHealthStateDir = "/var/run/probectl-ebpf-agent"
	healthFileInterval    = 2 * time.Second
	maxHealthStateBytes   = 16 << 10
)

// DefaultHealthStateMaxAge is the exec-probe freshness window. It is several
// write intervals so brief scheduling jitter does not flap readiness, but stale
// files from a wedged process fail closed.
const DefaultHealthStateMaxAge = 15 * time.Second

// healthChecker is the readiness/liveness source (the Agent satisfies it).
type healthChecker interface {
	Live() bool
	Ready() bool
}

type healthStateFile struct {
	Status    bool      `json:"status"`
	UpdatedAt time.Time `json:"updated_at"`
}

// StartHealthFileWriter writes liveness/readiness state for exec probes. The
// first write happens synchronously so a bad mount fails startup instead of
// letting Kubernetes discover it later through repeated probe failures.
func StartHealthFileWriter(ctx context.Context, dir string, c healthChecker) error {
	if dir == "" {
		return nil
	}
	if err := writeHealthFiles(dir, c); err != nil {
		return err
	}
	go func() {
		ticker := time.NewTicker(healthFileInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = writeHealthFiles(dir, c)
			}
		}
	}()
	return nil
}

func writeHealthFiles(dir string, c healthChecker) error {
	if c == nil {
		return errors.New("health state: nil checker")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("health state: create dir: %w", err)
	}
	now := time.Now().UTC()
	if err := writeHealthFile(dir, "live", healthStateFile{Status: c.Live(), UpdatedAt: now}); err != nil {
		return err
	}
	if err := writeHealthFile(dir, "ready", healthStateFile{Status: c.Ready(), UpdatedAt: now}); err != nil {
		return err
	}
	return nil
}

func writeHealthFile(dir, name string, st healthStateFile) error {
	if name != "live" && name != "ready" {
		return fmt.Errorf("health state: invalid file %q", name)
	}
	body, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("health state: encode %s: %w", name, err)
	}
	body = append(body, '\n')
	path := filepath.Join(dir, name+".json")
	tmp, err := os.CreateTemp(dir, "."+name+"-*.tmp")
	if err != nil {
		return fmt.Errorf("health state: create %s temp: %w", name, err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("health state: write %s: %w", name, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("health state: close %s: %w", name, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("health state: publish %s: %w", name, err)
	}
	return nil
}

// CheckHealthState verifies one exec-probe state file.
func CheckHealthState(dir, name string, maxAge time.Duration) error {
	if dir == "" {
		dir = DefaultHealthStateDir
	}
	if maxAge <= 0 {
		maxAge = DefaultHealthStateMaxAge
	}
	if name != "live" && name != "ready" {
		return fmt.Errorf("health state: invalid probe %q", name)
	}
	f, err := os.Open(filepath.Join(dir, name+".json"))
	if err != nil {
		return fmt.Errorf("health state: read %s: %w", name, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxHealthStateBytes+1))
	if err != nil {
		return fmt.Errorf("health state: read %s: %w", name, err)
	}
	if len(b) > maxHealthStateBytes {
		return fmt.Errorf("health state: read %s: file exceeds %d-byte limit", name, maxHealthStateBytes)
	}
	var st healthStateFile
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("health state: decode %s: %w", name, err)
	}
	if !st.Status {
		return fmt.Errorf("health state: %s=false", name)
	}
	if st.UpdatedAt.IsZero() {
		return fmt.Errorf("health state: %s missing updated_at", name)
	}
	if age := time.Since(st.UpdatedAt); age > maxAge {
		return fmt.Errorf("health state: %s stale (%s > %s)", name, age.Round(time.Second), maxAge)
	}
	return nil
}
