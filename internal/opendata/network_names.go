// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import (
	"context"
	"strings"
	"sync"
	"time"
)

const (
	networkNameTTL     = 24 * time.Hour
	networkNameMissTTL = 10 * time.Minute
	networkNameMax     = 20_000
	networkNameWorkers = 8
)

// networkNamer is a source that knows what a network number is called.
type networkNamer interface {
	asName(ctx context.Context, asn uint32) (string, bool)
}

type networkName struct {
	name    string
	expires time.Time
}

// NetworkTitle is what people call a network. A registry writes "GOOGLE - Google LLC, US": a
// handle, the name and a country.
func NetworkTitle(record string) string {
	if at := strings.LastIndex(record, ", "); at > 0 && at == len(record)-4 {
		record = record[:at]
	}
	if _, title, found := strings.Cut(record, " - "); found && title != "" {
		return title
	}
	return record
}

// networkNames remembers what networks are called, so that a page which shows the same
// twenty networks every ten seconds asks once a day.
type networkNames struct {
	mu    sync.Mutex
	known map[uint32]networkName
}

func (n *networkNames) get(asn uint32, now time.Time) (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	entry, ok := n.known[asn]
	return entry.name, ok && now.Before(entry.expires)
}

func (n *networkNames) put(asn uint32, name string, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.known == nil || len(n.known) >= networkNameMax {
		n.known = map[uint32]networkName{}
	}
	ttl := networkNameTTL
	if name == "" {
		ttl = networkNameMissTTL
	}
	n.known[asn] = networkName{name: name, expires: now.Add(ttl)}
}

// NetworkNames says what networks are called, as far as a source that is on knows it before
// ctx ends. A network whose name did not arrive in time is missing from the answer, not an
// error. A question carries a network number and nothing about whoever asks.
func (en *Enricher) NetworkNames(ctx context.Context, asns []uint32) map[uint32]string {
	out := map[uint32]string{}
	if en == nil {
		return out
	}
	en.mu.Lock()
	var source networkNamer
	for _, ms := range en.sources {
		if namer, ok := ms.src.(networkNamer); ok && ms.health.Enabled {
			source = namer
			break
		}
	}
	en.mu.Unlock()
	if source == nil {
		return out
	}
	now := time.Now()
	ask := map[uint32]bool{}
	for _, asn := range asns {
		if name, known := en.names.get(asn, now); known {
			if name != "" {
				out[asn] = name
			}
		} else if asn != 0 {
			ask[asn] = true
		}
	}
	work := make(chan uint32, len(ask))
	for asn := range ask {
		work <- asn
	}
	close(work)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for range min(networkNameWorkers, len(ask)) {
		wg.Go(func() {
			for asn := range work {
				if ctx.Err() != nil {
					return
				}
				record, ok := source.asName(ctx, asn)
				if !ok && ctx.Err() != nil {
					return // out of time, which says nothing about the network
				}
				name := NetworkTitle(record)
				en.names.put(asn, name, now)
				if ok {
					mu.Lock()
					out[asn] = name
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	return out
}
