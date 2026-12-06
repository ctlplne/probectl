// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package secrets

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"time"
)

// FromEnv builds a Resolver with every backend the environment configures
// (env is always available). lease <= 0 takes DefaultLease. Misconfigured
// backends are an ERROR (fail closed), not a silent skip.
func FromEnv(lease time.Duration) (*Resolver, error) {
	getenv := os.Getenv
	backends := []Source{NewEnvSource(getenv)}
	v, err := NewVaultSource(getenv)
	if err != nil {
		return nil, err
	}
	if v != nil {
		backends = append(backends, v)
	}
	ca, err := NewCyberArkSource(getenv)
	if err != nil {
		return nil, err
	}
	if ca != nil {
		backends = append(backends, ca)
	}
	if a := NewAWSSource(getenv); a != nil {
		backends = append(backends, a)
	}
	if az := NewAzureSource(getenv); az != nil {
		backends = append(backends, az)
	}
	g, err := NewGCPSource(getenv, readOwnerOnlyCredentialFile)
	if err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	if g != nil {
		backends = append(backends, g)
	}
	return NewResolver(lease, backends...)
}

// readOwnerOnlyCredentialFile is the production GCP key reader. It checks
// both the named path and the opened inode so a link or a permissive file does
// not load service-account private key material (docs/guardrails.md G7-6).
func readOwnerOnlyCredentialFile(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || (runtime.GOOS != "windows" && before.Mode().Perm()&0o077 != 0) {
		return nil, fmt.Errorf("credential file must be regular and deny group and other access")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) ||
		(runtime.GOOS != "windows" && after.Mode().Perm()&0o077 != 0) {
		return nil, fmt.Errorf("credential file changed or has unsafe permissions")
	}
	return io.ReadAll(f)
}
