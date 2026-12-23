// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

const (
	// RPKIListName names the downloaded list of signed route origins.
	RPKIListName = "rpki-list"
	// DefaultRPKIListURL is Cloudflare's public copy of what rpki-client validated.
	DefaultRPKIListURL = "https://rpki.cloudflare.com/rpki.json"

	rpkiListCadence = 2 * time.Hour
	// rpkiListMaxAge is how old the list may be and still judge a route. Networks
	// change their signed origins over days, so half a day costs little, and it rides
	// out a publisher's outage.
	rpkiListMaxAge = 12 * time.Hour
	rpkiListLimit  = 256 << 20
)

// RPKIList downloads the whole public list of signed route origins: which network
// may announce which addresses. The request names the list and nothing else, so its
// publisher learns nothing about the addresses probectl compares it with.
type RPKIList struct {
	url       string
	directory string
	client    Doer
	memory    int64
	work      int64
}

// NewRPKIList reads the list at address, which must be https. directory holds the
// download while it is read.
func NewRPKIList(address, directory string, memoryBytes, workUnits int64, client Doer) (*RPKIList, error) {
	target, err := url.Parse(address)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.RawQuery != "" || target.Fragment != "" {
		return nil, errors.New("the list of signed route origins needs an https address without credentials or a query")
	}
	if client == nil {
		client = crypto.HardenedHTTPClient(5 * time.Minute)
	}
	return &RPKIList{url: address, directory: directory, client: client, memory: memoryBytes, work: workUnits}, nil
}

// Fetch downloads and reads one complete list.
func (l *RPKIList) Fetch(ctx context.Context, now time.Time) (*RPKIVRPs, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, l.url, nil)
	if err != nil {
		return nil, err
	}
	response, err := l.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("signed route origins: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("signed route origins: %s answered %d", request.URL.Hostname(), response.StatusCode)
	}
	if err := os.MkdirAll(l.directory, 0o700); err != nil {
		return nil, fmt.Errorf("signed route origins: %w", err)
	}
	stage, err := os.MkdirTemp(l.directory, ".rpki-")
	if err != nil {
		return nil, fmt.Errorf("signed route origins: %w", err)
	}
	defer os.RemoveAll(stage)
	file := filepath.Join(stage, "list.json")
	if err := writeWhole(file, response.Body, rpkiListLimit); err != nil {
		return nil, fmt.Errorf("signed route origins: %w", err)
	}
	list, err := LoadRPKIVRPs(ctx, file, rpkiListMaxAge, l.memory, l.work, now)
	if err != nil {
		return nil, fmt.Errorf("signed route origins: %w", err)
	}
	if !list.snapshot.Current {
		return nil, fmt.Errorf("signed route origins: %s serves a list without a current build time", request.URL.Hostname())
	}
	list.origin = l.url
	return list, nil
}

func writeWhole(path string, body io.Reader, limit int64) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	written, err := io.Copy(file, io.LimitReader(body, limit+1))
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	if written > limit {
		return fmt.Errorf("larger than %d MB", limit>>20)
	}
	return nil
}

func rpkiListAUP(address string) AUP {
	host := address
	if target, err := url.Parse(address); err == nil {
		host = target.Hostname()
	}
	out := AUP{License: "Terms of the list's publisher; the underlying TAL and repository terms apply", URL: "https://" + host + "/",
		CommercialUse: CommercialUnknown, Redistribution: "Used in this deployment only; probectl does not pass the list on"}
	if strings.HasSuffix(host, "cloudflare.com") {
		out.Attribution = "RPKI data published by Cloudflare"
	}
	return out
}

// Records is how many signed origins the list holds.
func (p *RPKIVRPs) Records() int64 { return p.snapshot.Records }

// UseRPKI puts a freshly downloaded list in the place of the one before it. The operator's
// own validator file, if there is one, stays the only source: two lists could contradict
// each other.
func (en *Enricher) UseRPKI(list *RPKIVRPs) {
	en.mu.Lock()
	defer en.mu.Unlock()
	fresh := &managedSource{src: list, health: Health{Enabled: true, Status: "ok", LastSuccess: time.Now()}}
	for i, ms := range en.sources {
		if _, ok := ms.src.(*RPKIVRPs); ok {
			if ms.src.Descriptor().Name == RPKIListName {
				en.sources[i] = fresh
				en.generation++
			}
			return
		}
	}
	en.sources = append(en.sources, fresh)
	en.generation++
}

// ForgetRPKIList drops a downloaded list and the memory it takes. The operator's own
// file stays.
func (en *Enricher) ForgetRPKIList() {
	en.mu.Lock()
	defer en.mu.Unlock()
	kept := en.sources[:0:0]
	for _, ms := range en.sources {
		if ms.src.Descriptor().Name != RPKIListName {
			kept = append(kept, ms)
		}
	}
	if len(kept) != len(en.sources) {
		en.sources = kept
		en.generation++
	}
}
