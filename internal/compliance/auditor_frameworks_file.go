// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package compliance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
)

// maxFrameworksFileBytes bounds PROBECTL_COMPLIANCE_FRAMEWORKS_FILE.
const maxFrameworksFileBytes = 256 << 10

// maxFrameworkMappings bounds the mappings one file may hold.
const maxFrameworkMappings = 200

// LoadFrameworkMappings reads the operator's framework mappings for the
// auditor bundle (FX-48, F43): a JSON array of {id, framework, area, ref,
// sections}. ref is where the operator records the article or control its
// counsel or auditor gave; sections must name the bundle's sections. An
// empty path returns nil, which keeps DefaultFrameworkMappings. Any malformed
// entry fails, so a bundle never carries a mapping the operator did not mean.
func LoadFrameworkMappings(path string) ([]FrameworkMapping, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("compliance: framework mappings: %w", err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxFrameworksFileBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, fmt.Errorf("compliance: framework mappings: %w", readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("compliance: framework mappings: %w", closeErr)
	}
	if len(raw) > maxFrameworksFileBytes {
		return nil, fmt.Errorf("compliance: framework mappings exceed %d bytes", maxFrameworksFileBytes)
	}
	return ParseFrameworkMappings(raw)
}

// ParseFrameworkMappings validates a JSON array of framework mappings.
func ParseFrameworkMappings(raw []byte) ([]FrameworkMapping, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var mappings []FrameworkMapping
	if err := dec.Decode(&mappings); err != nil {
		return nil, fmt.Errorf("compliance: framework mappings must be a JSON array of {id, framework, area, ref, sections}: %w", err)
	}
	if len(mappings) == 0 || len(mappings) > maxFrameworkMappings {
		return nil, fmt.Errorf("compliance: framework mappings must hold 1 to %d entries", maxFrameworkMappings)
	}
	seen := map[string]bool{}
	for i, m := range mappings {
		switch {
		case m.ID == "" || len(m.ID) > 64:
			return nil, fmt.Errorf("compliance: framework mapping %d: id must be 1 to 64 characters", i)
		case seen[m.ID]:
			return nil, fmt.Errorf("compliance: framework mapping id %q appears twice", m.ID)
		case m.Framework == "" || len(m.Framework) > 64:
			return nil, fmt.Errorf("compliance: framework mapping %q: framework must be 1 to 64 characters", m.ID)
		case m.Area == "" || len(m.Area) > 500:
			return nil, fmt.Errorf("compliance: framework mapping %q: area must be 1 to 500 characters", m.ID)
		case len(m.Ref) > 500:
			return nil, fmt.Errorf("compliance: framework mapping %q: ref is longer than 500 characters", m.ID)
		case len(m.Sections) == 0:
			return nil, fmt.Errorf("compliance: framework mapping %q names no bundle section", m.ID)
		}
		for _, kind := range m.Sections {
			if !slices.Contains(AuditorSectionKinds, kind) {
				return nil, fmt.Errorf("compliance: framework mapping %q names an unknown section %q", m.ID, kind)
			}
		}
		seen[m.ID] = true
	}
	return mappings, nil
}
