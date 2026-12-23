// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

const (
	peeringDirectoryTTL   = 24 * time.Hour
	peeringDirectoryMax   = 2000
	peeringDirectoryBody  = 8 << 20
	peeringDirectoryRetry = 5 * time.Minute // after a refusal, leave the publisher alone this long
)

// Exchange is a place where networks meet to exchange traffic directly.
type Exchange struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// PeeringProfile is what a network publishes about meeting others.
type PeeringProfile struct {
	Name      string     `json:"name"`
	Policy    string     `json:"policy"` // "Open", "Selective", "Restrictive", "No", or empty when it states none
	Exchanges []Exchange `json:"exchanges"`
}

// PeeringDirectory answers from PeeringDB where networks meet and whether they peer. It asks
// once a day for a network, and only about the networks on a page someone opened. A question
// carries network numbers and nothing about whoever asks.
type PeeringDirectory struct {
	client Doer
	base   string
	now    func() time.Time

	turn  chan struct{} // one question at a time; whoever holds it may read and write the rest
	known map[uint32]peeringProfileEntry
	rest  time.Time // no questions before this time
}

type peeringProfileEntry struct {
	profile PeeringProfile
	expires time.Time
}

// NewPeeringDirectory returns the directory; a nil client is the hardened HTTPS client.
func NewPeeringDirectory(client Doer) *PeeringDirectory {
	if client == nil {
		client = crypto.HardenedHTTPClient(15 * time.Second)
	}
	return &PeeringDirectory{client: client, base: peeringDBBase, now: time.Now, turn: make(chan struct{}, 1), known: map[uint32]peeringProfileEntry{}}
}

// Profiles returns what is published about each network. A network that publishes nothing has
// an empty profile. If PeeringDB does not answer, what is already known comes back with the
// error.
func (d *PeeringDirectory) Profiles(ctx context.Context, asns []uint32) (map[uint32]PeeringProfile, error) {
	out := map[uint32]PeeringProfile{}
	select {
	case d.turn <- struct{}{}:
		defer func() { <-d.turn }()
	case <-ctx.Done():
		return out, fmt.Errorf("PeeringDB: %w", ctx.Err())
	}
	now := d.now()
	var ask []string
	for _, asn := range asns {
		entry, ok := d.known[asn]
		switch {
		case asn == 0:
		case ok && now.Before(entry.expires):
			out[asn] = entry.profile
		default:
			ask = append(ask, strconv.FormatUint(uint64(asn), 10))
		}
	}
	if len(ask) == 0 {
		return out, nil
	}
	if now.Before(d.rest) {
		return out, fmt.Errorf("PeeringDB asked for fewer questions; it is asked again at %s", d.rest.UTC().Format("15:04 UTC"))
	}
	fresh, err := d.ask(ctx, strings.Join(ask, ","))
	if err != nil {
		if !errors.Is(ctx.Err(), context.Canceled) { // whoever asked did not just leave
			d.rest = now.Add(peeringDirectoryRetry)
		}
		return out, err
	}
	if len(d.known)+len(ask) > peeringDirectoryMax {
		d.known = map[uint32]peeringProfileEntry{}
	}
	for _, raw := range ask {
		number, _ := strconv.ParseUint(raw, 10, 32)
		asn := uint32(number)
		profile := fresh[asn]
		if profile.Exchanges == nil {
			profile.Exchanges = []Exchange{}
		}
		d.known[asn] = peeringProfileEntry{profile: profile, expires: now.Add(peeringDirectoryTTL)}
		out[asn] = profile
	}
	return out, nil
}

func (d *PeeringDirectory) ask(ctx context.Context, asns string) (map[uint32]PeeringProfile, error) {
	var networks struct {
		Data []struct {
			ASN    uint32 `json:"asn"`
			Name   string `json:"name"`
			Policy string `json:"policy_general"`
		} `json:"data"`
	}
	if err := d.get(ctx, "/net?fields=asn,name,policy_general&asn__in="+asns, &networks); err != nil {
		return nil, err
	}
	var ports struct {
		Data []struct {
			ASN         uint32 `json:"asn"`
			IXID        int    `json:"ix_id"`
			Name        string `json:"name"`
			Operational *bool  `json:"operational"`
		} `json:"data"`
	}
	if err := d.get(ctx, "/netixlan?fields=asn,ix_id,name,operational&asn__in="+asns, &ports); err != nil {
		return nil, err
	}
	out := map[uint32]PeeringProfile{}
	for _, network := range networks.Data {
		out[network.ASN] = PeeringProfile{Name: network.Name, Policy: network.Policy, Exchanges: []Exchange{}}
	}
	for _, port := range ports.Data {
		if port.Operational != nil && !*port.Operational || port.IXID < 1 {
			continue
		}
		profile := out[port.ASN]
		if !slices.ContainsFunc(profile.Exchanges, func(e Exchange) bool { return e.ID == port.IXID }) {
			profile.Exchanges = append(profile.Exchanges, Exchange{ID: port.IXID, Name: port.Name})
		}
		out[port.ASN] = profile
	}
	for asn, profile := range out {
		slices.SortFunc(profile.Exchanges, func(a, b Exchange) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
		out[asn] = profile
	}
	return out, nil
}

func (d *PeeringDirectory) get(ctx context.Context, path string, into any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, d.base+path, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	response, err := d.client.Do(request)
	if err != nil {
		return fmt.Errorf("PeeringDB: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("PeeringDB answered %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, peeringDirectoryBody+1))
	if err != nil {
		return fmt.Errorf("PeeringDB: %w", err)
	}
	if len(body) > peeringDirectoryBody {
		return fmt.Errorf("PeeringDB sent more than %d MB", peeringDirectoryBody>>20)
	}
	if err := json.Unmarshal(body, into); err != nil {
		return fmt.Errorf("PeeringDB sent something unreadable: %w", err)
	}
	return nil
}
