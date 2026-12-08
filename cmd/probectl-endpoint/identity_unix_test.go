// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build !windows

package main

import (
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/endpoint"
)

func TestEndpointMissingIdentityGuidanceNamesConfigInsteadOfAgentFlags(t *testing.T) {
	_, err := loadEndpointIdentity(&endpoint.Config{})
	if err == nil || strings.Contains(err.Error(), "--") || !strings.Contains(err.Error(), "identity directory") {
		t.Fatalf("endpoint identity guidance = %v, want caller-neutral configuration error", err)
	}
}
