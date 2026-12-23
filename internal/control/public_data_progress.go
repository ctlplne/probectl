// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/outage"
	"github.com/ctlplne/probectl/internal/publicdata"
)

// publicDataProgress is how one source's fetching goes.
type publicDataProgress struct {
	mu    sync.Mutex
	state publicdata.Health
}

func (p *publicDataProgress) set(change func(*publicdata.Health)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change(&p.state)
}

func (p *publicDataProgress) reset() {
	p.set(func(h *publicdata.Health) { *h = publicdata.Health{} })
}

func (p *publicDataProgress) failed(err error) {
	p.set(func(h *publicdata.Health) { h.Status, h.Detail = "failed", err.Error() })
}

func (p *publicDataProgress) done(items int64) {
	p.set(func(h *publicdata.Health) {
		*h = publicdata.Health{Status: "ok", LastSuccess: time.Now().UTC(), Items: items}
	})
}

func (p *publicDataProgress) health() publicdata.Health {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state.Status == "" {
		return publicdata.Health{Status: "starting"}
	}
	return p.state
}

// ThreatFeedsHealth sums up the threat feeds: one that works is enough to be "ok".
func ThreatFeedsHealth(refresher *opendata.IntelRefresher) func() publicdata.Health {
	return func() publicdata.Health {
		out := publicdata.Health{Status: "starting"}
		for _, feed := range refresher.Status() {
			out.Items += int64(feed.IOCCount)
			if feed.Health.LastSuccess.After(out.LastSuccess) {
				out.LastSuccess = feed.Health.LastSuccess
			}
			switch {
			case feed.Health.Status == "ok" && !feed.Health.LastSuccess.IsZero():
				out.Status = "ok"
			case feed.Health.LastError != "" && out.Status != "ok":
				out.Status, out.Detail = "failed", feed.Health.LastError
			}
		}
		if out.Status == "ok" {
			out.Detail = ""
		}
		return out
	}
}

// OutageFeedsHealth sums up the outage feeds: one that works is enough to be "ok".
func OutageFeedsHealth(refresher *outage.Refresher) func() publicdata.Health {
	return func() publicdata.Health {
		out := publicdata.Health{Status: "starting"}
		for _, feed := range refresher.Health() {
			out.Items += int64(feed.Events)
			if feed.LastSuccess.After(out.LastSuccess) {
				out.LastSuccess = feed.LastSuccess
			}
			switch {
			case feed.Status == "ok":
				out.Status = "ok"
			case feed.Status == "failed" && out.Status != "ok":
				out.Status, out.Detail = "failed", feed.LastError
			}
		}
		if out.Status == "ok" {
			out.Detail = ""
		}
		return out
	}
}
