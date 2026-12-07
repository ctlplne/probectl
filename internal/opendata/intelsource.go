// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// KindThreatIntel classifies threat-intel feeds.
const KindThreatIntel Kind = "threat_intel"

// ThreatIntelSource is a threat-intel feed adapter (S28): it fetches a public feed
// and normalizes it into IOCs, with per-source AUP / provenance. SEVERAL feeds
// restrict commercial redistribution — tracked in the Descriptor's AUP (relevant
// to MSP resale, NOT to single-tenant OSS use — docs/editions.md/§10).
type ThreatIntelSource interface {
	Descriptor() Descriptor
	Fetch(ctx context.Context) ([]IOC, error)
}

// lineFeed is a generic line-based feed: it GETs a URL and parses each
// non-comment line into an IOC. The fetch is over hardened TLS (certificate
// validation on — guardrail 12) and treats the body as untrusted input; a failed
// fetch returns an error (the refresher keeps the prior IOCs — graceful
// degradation, guardrail 10).
type lineFeed struct {
	desc   Descriptor
	url    string
	client Doer
	parse  func(line string) (IOC, bool)
}

const (
	maxThreatIntelFeedBytes = 32 << 20
	maxThreatIntelLineBytes = 1 << 20
)

func (f *lineFeed) Descriptor() Descriptor { return f.desc }

func (f *lineFeed) Fetch(ctx context.Context) ([]IOC, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("threatintel %s: %w", f.desc.Name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("threatintel %s: status %d", f.desc.Name, resp.StatusCode)
	}
	iocs, err := parseFeed(resp.Body, f.parse)
	if err != nil {
		return nil, fmt.Errorf("threatintel %s: %w", f.desc.Name, err)
	}
	return iocs, nil
}

// parseFeed applies a per-line parser over a feed body, skipping blank/comment
// lines. A truncated or unreadable body is rejected in full so the refresher
// keeps its last-good indicators (docs/guardrails.md G7-10).
func parseFeed(r io.Reader, parse func(string) (IOC, bool)) ([]IOC, error) {
	var out []IOC
	limited := &io.LimitedReader{R: r, N: maxThreatIntelFeedBytes + 1}
	sc := bufio.NewScanner(limited)
	sc.Buffer(make([]byte, 0, 64*1024), maxThreatIntelLineBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		if ioc, ok := parse(line); ok {
			out = append(out, ioc)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan feed: %w", err)
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("feed exceeds %d bytes", maxThreatIntelFeedBytes)
	}
	return out, nil
}

func defaultIntelClient() Doer { return crypto.HardenedHTTPClient(15 * time.Second) }
