// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package collectorlink is how a bus collector asks the control plane what to
// do: over HTTPS, with an API token that can do nothing else, one JSON question
// at a time. The collector always asks; the control plane never calls it.
package collectorlink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

const (
	timeout     = 30 * time.Second
	maxResponse = 4 << 20

	defaultInterval = 30 * time.Second
	minInterval     = 10 * time.Second
)

// Config is where the control plane is and how the collector proves itself.
type Config struct {
	// APIURL is the control plane's HTTPS origin, e.g. https://probectl:8443.
	APIURL string `yaml:"api_url"`
	// CAFile verifies the control plane's certificate; empty uses system roots.
	CAFile string `yaml:"ca_file"`
	// TokenFile holds the API token, whose one scope is this collector's work.
	TokenFile string `yaml:"token_file"`
	// Interval between questions; default 30s, minimum 10s.
	Interval time.Duration `yaml:"interval"`
}

// Validate checks the link and fills in the interval. The error names the keys
// of the section the link is configured in.
func (c *Config) Validate(section, scope string) error {
	u, err := url.Parse(c.APIURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("%s.api_url must be the control plane's HTTPS URL", section)
	}
	if c.TokenFile == "" {
		return fmt.Errorf("%s.token_file is required (a token holding only %s)", section, scope)
	}
	if c.Interval == 0 {
		c.Interval = defaultInterval
	}
	if c.Interval < minInterval {
		return fmt.Errorf("%s.interval must be at least %s", section, minInterval)
	}
	return nil
}

// Link asks the control plane.
type Link struct {
	base, tokenFile string
	client          *http.Client
}

// New builds the link from a validated config.
func New(cfg Config) (*Link, error) {
	client := crypto.HardenedHTTPClient(timeout)
	if cfg.CAFile != "" {
		var err error
		if client, err = crypto.HardenedHTTPClientWithCAFile(timeout, cfg.CAFile); err != nil {
			return nil, fmt.Errorf("control plane CA: %w", err)
		}
	}
	return &Link{base: strings.TrimRight(cfg.APIURL, "/"), tokenFile: cfg.TokenFile, client: client}, nil
}

// token is re-read each time, so a rotated token file is picked up.
func (l *Link) token() (string, error) {
	raw, err := os.ReadFile(l.tokenFile)
	if err != nil {
		return "", fmt.Errorf("read the token: %w", err)
	}
	if t := strings.TrimSpace(string(raw)); t != "" {
		return t, nil
	}
	return "", errors.New("the token file is empty")
}

// Refused is an answer of the control plane other than a success.
type Refused struct {
	Path   string
	Status int
	Said   string
}

func (r *Refused) Error() string { return fmt.Sprintf("%s: HTTP %d: %s", r.Path, r.Status, r.Said) }

// Final says that the same request would be refused again.
func (r *Refused) Final() bool {
	return r.Status/100 == 4 && r.Status != http.StatusRequestTimeout && r.Status != http.StatusTooManyRequests
}

// Post sends one JSON question and reads the answer into out, unless out is nil.
func (l *Link) Post(ctx context.Context, path string, body, out any) error {
	token, err := l.token()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.base+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := l.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return &Refused{Path: path, Status: resp.StatusCode, Said: strings.TrimSpace(string(data))}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}
