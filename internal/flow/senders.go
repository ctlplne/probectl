// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flow

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/ctlplne/probectl/internal/collectorlink"
)

// Routers added in the console. An operator can name the routers whose flow a
// collector takes in its own file (allowed_sources), or in the console: the
// collector then asks the control plane for its tenant's list, and takes flow
// from those addresses as well. It asks with a token that can do nothing else.
//
// The list only ever adds single addresses to the listeners the collector
// already runs. Until the first answer, and whenever there is none, a listener
// without a list of its own takes nothing (docs/guardrails.md G7-12).

// SendersPermission is the one scope of the token a collector asks with.
const SendersPermission = "flow.senders.collect"

// MaxConsoleSenders bounds a tenant's list.
const MaxConsoleSenders = 1000

// SendersConfig lets a flow collector take the routers added in the console.
type SendersConfig struct {
	collectorlink.Config `yaml:",inline"`
	// Address is where routers reach this collector, as the console shows it to
	// whoever sets up a router. Empty shows the addresses of this computer.
	Address string `yaml:"address"`
}

// Enabled reports whether the console's list is used.
func (s SendersConfig) Enabled() bool { return s.APIURL != "" }

func (s *SendersConfig) validate() error {
	if !s.Enabled() {
		return nil
	}
	if err := s.Validate("senders", SendersPermission); err != nil {
		return fmt.Errorf("flow: %w", err)
	}
	if len(s.Address) > 253 {
		return fmt.Errorf("flow: senders.address is too long for a host name")
	}
	return nil
}

// SendersQuestion is what a collector says about itself when it asks: where a
// router can send to.
type SendersQuestion struct {
	CollectorID string           `json:"collector_id"`
	Addresses   []string         `json:"addresses"`
	Listeners   []SenderListener `json:"listeners"`
}

// SenderListener is one port a collector takes flow on.
type SenderListener struct {
	Protocol string `json:"protocol"` // netflow | ipfix | sflow
	Port     uint16 `json:"port"`
}

// SendersAnswer is the tenant's list.
type SendersAnswer struct {
	Senders []string `json:"senders"`
}

// SendersLink asks the control plane for the tenant's list.
type SendersLink interface {
	Senders(ctx context.Context, q SendersQuestion) (SendersAnswer, error)
}

type httpSendersLink struct{ link *collectorlink.Link }

// NewSendersLink builds the HTTPS link from a validated config.
func NewSendersLink(cfg SendersConfig) (SendersLink, error) {
	link, err := collectorlink.New(cfg.Config)
	if err != nil {
		return nil, fmt.Errorf("flow: senders: %w", err)
	}
	return httpSendersLink{link: link}, nil
}

func (l httpSendersLink) Senders(ctx context.Context, q SendersQuestion) (SendersAnswer, error) {
	var a SendersAnswer
	err := l.link.Post(ctx, "/v1/flow-senders/work", q, &a)
	return a, err
}

// WithConsoleSenders must be called before Start.
func (c *Collector) WithConsoleSenders(link SendersLink) { c.sendersLink = link }

func (c *Collector) sendersLoop(ctx context.Context) {
	ticker := time.NewTicker(c.cfg.Senders.Interval)
	defer ticker.Stop()
	for {
		c.sendersOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-c.done:
			return
		case <-ticker.C:
		}
	}
}

// sendersOnce asks once. Without an answer the last list stays: a control plane
// that restarts must not cut off the routers that were already allowed.
func (c *Collector) sendersOnce(ctx context.Context) {
	answer, err := c.sendersLink.Senders(ctx, c.sendersQuestion())
	if err != nil {
		if ctx.Err() == nil {
			c.log.Warn("flow: could not ask the console which routers to take flow from; the last list stays", "error", err.Error())
		}
		return
	}
	if len(answer.Senders) > MaxConsoleSenders {
		c.log.Warn("flow: the console's list of routers is too long and was not used", "routers", len(answer.Senders))
		return
	}
	allowed := make(map[netip.Addr]struct{}, len(answer.Senders))
	for _, raw := range answer.Senders {
		if addr, err := ParseSender(raw); err == nil {
			allowed[addr] = struct{}{}
		}
	}
	if before := c.consoleSenders.Swap(&allowed); before == nil || !sameSenders(*before, allowed) {
		c.log.Info("flow: taking flow from the routers added in the console", "routers", len(allowed))
	}
}

func sameSenders(a, b map[netip.Addr]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for addr := range a {
		if _, ok := b[addr]; !ok {
			return false
		}
	}
	return true
}

// ParseSender reads the address a router sends from: one unicast address, never
// a range, so that a list says exactly who may send.
func ParseSender(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("%q is not the address of one router", raw)
	}
	return addr.Unmap(), nil
}

func (c *Collector) consoleAllows(ip netip.Addr) bool {
	allowed := c.consoleSenders.Load()
	if allowed == nil {
		return false
	}
	_, ok := (*allowed)[ip]
	return ok
}

func (c *Collector) sendersQuestion() SendersQuestion {
	q := SendersQuestion{CollectorID: c.cfg.AgentID, Addresses: []string{}, Listeners: []SenderListener{}}
	for _, protocol := range []string{"netflow", "ipfix", "sflow"} {
		if _, port, err := net.SplitHostPort(c.localAddr(protocol)); err == nil {
			if n, err := strconv.ParseUint(port, 10, 16); err == nil {
				q.Listeners = append(q.Listeners, SenderListener{Protocol: protocol, Port: uint16(n)})
			}
		}
	}
	if c.cfg.Senders.Address != "" {
		q.Addresses = append(q.Addresses, c.cfg.Senders.Address)
		return q
	}
	q.Addresses = append(q.Addresses, c.reachableAddresses()...)
	return q
}

// reachableAddresses is where another computer could reach the listeners: the
// address they are bound to, or this computer's own.
func (c *Collector) reachableAddresses() []string {
	const most = 8
	out := []string{}
	add := func(addr netip.Addr) {
		addr = addr.Unmap()
		if s := addr.String(); addr.IsGlobalUnicast() && !slices.Contains(out, s) && len(out) < most {
			out = append(out, s)
		}
	}
	anywhere := false
	for _, protocol := range []string{"netflow", "ipfix", "sflow"} {
		if bound, err := netip.ParseAddrPort(c.localAddr(protocol)); err == nil {
			anywhere = anywhere || bound.Addr().IsUnspecified()
			add(bound.Addr())
		}
	}
	if anywhere {
		local, _ := net.InterfaceAddrs()
		for _, one := range local {
			if prefix, err := netip.ParsePrefix(one.String()); err == nil {
				add(prefix.Addr())
			}
		}
	}
	return out
}
