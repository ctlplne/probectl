// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
)

// ServerTrust asks a control plane for its certificate and returns the authority to trust
// from then on. The certificate has to match the pin, or without one, has to be one that
// this computer trusts already. Nothing secret is sent.
func ServerTrust(ctx context.Context, server, caPin string) ([]byte, error) {
	address, err := enrollmentEndpoint(server, "/healthz", false)
	if err != nil {
		return nil, err
	}
	client, trust, err := enrollHTTPClientCapturing(caPin, "")
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the control plane at %s cannot be reached or trusted: %w", server, err)
	}
	_ = resp.Body.Close()
	if anchor := trust(); len(anchor) > 0 {
		return anchor, nil
	}
	if resp.TLS != nil && len(resp.TLS.VerifiedChains) > 0 {
		// This computer checked the certificate. What it went by ends the chain.
		chain := resp.TLS.VerifiedChains[0]
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain[len(chain)-1].Raw}), nil
	}
	return nil, errors.New("the control plane showed no certificate")
}
