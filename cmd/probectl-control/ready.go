// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// runReady asks the control plane beside it whether it is ready. It is the health
// check of the container, whose image has no shell and no curl:
//
//	healthcheck: { test: ["CMD", "/usr/local/bin/app", "ready"] }
//
// It trusts exactly the certificate that the control plane is set to serve.
func runReady(getenv func(string) string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addr := strings.TrimSpace(getenv("PROBECTL_HTTP_ADDR"))
	if addr == "" {
		addr = ":8443"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("ready: PROBECTL_HTTP_ADDR: %w", err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	client, scheme := crypto.HardenedHTTPClient(5*time.Second), "http"
	transport := client.Transport.(*http.Transport)
	transport.Proxy, transport.DisableKeepAlives = nil, true // it asks itself
	if certFile := strings.TrimSpace(getenv("PROBECTL_TLS_CERT_FILE")); certFile != "" {
		if transport.TLSClientConfig, err = ownCertificateTLS(certFile); err != nil {
			return fmt.Errorf("ready: %w", err)
		}
		scheme = "https"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(host, port)+"/readyz", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("ready: the control plane does not answer: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ready: the control plane answers %s", resp.Status)
	}
	return nil
}

// ownCertificateTLS trusts the server certificate in certFile and no other.
func ownCertificateTLS(certFile string) (*tls.Config, error) {
	body, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(body)
	if block == nil {
		return nil, errors.New("the server certificate is not PEM")
	}
	leaf, err := crypto.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	pool, err := crypto.CertPoolFromPEM(pem.EncodeToMemory(block))
	if err != nil {
		return nil, err
	}
	cfg := crypto.InternalClientTLSConfig()
	cfg.RootCAs = pool
	switch {
	case len(leaf.DNSNames) > 0:
		cfg.ServerName = strings.Replace(leaf.DNSNames[0], "*", "probectl", 1)
	case len(leaf.IPAddresses) > 0:
		cfg.ServerName = leaf.IPAddresses[0].String()
	default:
		return nil, errors.New("the server certificate carries no name")
	}
	return cfg, nil
}
