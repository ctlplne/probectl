// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"time"
)

const maxFixtureFileBytes = 8 << 20

// Source is a stream of observed flows. The live source is a CO-RE eBPF program
// (built only under -tags ebpf); the FixtureSource replays recorded flows for
// CI / macOS / unprivileged hosts. Drops reports cumulative source-side drops;
// live sources may also expose typed DropStats with kernel-side loss reasons.
type Source interface {
	// Flows returns a channel of observed flows, closed when ctx is canceled or
	// the source is exhausted.
	Flows(ctx context.Context) (<-chan Flow, error)
	// Drops returns the cumulative dropped-record count.
	Drops() uint64
	// Close releases source resources.
	Close() error
}

// FixtureSource replays flows from a recorded JSON file (an array of records).
// It needs no privileges and runs anywhere — the no-kernel path the S20 sprint
// requires for CI, and the default for macOS / unprivileged containers.
type FixtureSource struct {
	flows []Flow
	// replay, when > 0, sends the recording again every interval until the
	// context ends; 0 sends it once and closes the channel.
	replay time.Duration
}

// WithReplay makes the source replay its recording about every interval (see
// Config.FixtureReplay); an interval of 0 keeps the single pass.
func (s *FixtureSource) WithReplay(every time.Duration) *FixtureSource {
	s.replay = every
	return s
}

// replayWait is the wait after a pass: short, then long, averaging every. A
// recording repeated on the dot is what a C2 heartbeat looks like, so the
// evaluation stack's own sample raised a beaconing alert (DPR-1103).
// Alternating keeps the timing uneven however the random parts fall.
func replayWait(every time.Duration, pass int) time.Duration {
	wait := every/4 + time.Duration(rand.Int64N(int64(every)/2+1))
	if pass%2 == 1 {
		wait += every
	}
	return wait
}

// fixtureFlow is the flat, human-editable JSON shape of a recorded flow.
type fixtureFlow struct {
	TenantID    string `json:"tenant_id"`
	AgentID     string `json:"agent_id"`
	Host        string `json:"host"`
	SrcAddress  string `json:"source_address"`
	SrcPort     uint32 `json:"source_port"`
	SrcPID      uint32 `json:"source_pid"`
	DstAddress  string `json:"destination_address"`
	DstPort     uint32 `json:"destination_port"`
	Transport   string `json:"network_transport"`
	NetworkType string `json:"network_type"`
	Bytes       uint64 `json:"bytes"`
	Packets     uint64 `json:"packets"`
	Direction   string `json:"direction"`
	State       string `json:"state"`
}

// NewFixtureSource loads recorded flows from path.
func NewFixtureSource(path string) (*FixtureSource, error) {
	data, err := readFixtureFile(path)
	if err != nil {
		return nil, fmt.Errorf("ebpf: read fixture: %w", err)
	}
	var recs []fixtureFlow
	if err := json.Unmarshal(data, &recs); err != nil {
		return nil, fmt.Errorf("ebpf: parse fixture: %w", err)
	}
	flows := make([]Flow, 0, len(recs))
	for _, r := range recs {
		flows = append(flows, Flow{
			TenantID:    r.TenantID,
			AgentID:     r.AgentID,
			Host:        r.Host,
			Source:      Endpoint{Address: r.SrcAddress, Port: r.SrcPort, PID: r.SrcPID},
			Destination: Endpoint{Address: r.DstAddress, Port: r.DstPort},
			Transport:   r.Transport,
			NetworkType: r.NetworkType,
			Bytes:       r.Bytes,
			Packets:     r.Packets,
			Direction:   r.Direction,
			State:       r.State,
		})
	}
	return &FixtureSource{flows: flows}, nil
}

func readFixtureFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxFixtureFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFixtureFileBytes {
		return nil, fmt.Errorf("fixture file exceeds %d-byte limit", maxFixtureFileBytes)
	}
	return data, nil
}

// Flows emits the recorded flows once, then closes the channel.
func (s *FixtureSource) Flows(ctx context.Context) (<-chan Flow, error) {
	ch := make(chan Flow)
	go func() {
		defer close(ch)
		for pass := 0; ; pass++ {
			for _, f := range s.flows {
				select {
				case <-ctx.Done():
					return
				case ch <- f:
				}
			}
			if s.replay <= 0 {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(replayWait(s.replay, pass)):
			}
		}
	}()
	return ch, nil
}

// Drops is always 0 for a fixture source.
func (s *FixtureSource) Drops() uint64 { return 0 }

// Close is a no-op for a fixture source.
func (s *FixtureSource) Close() error { return nil }
