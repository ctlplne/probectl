// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"bytes"
	"sync"

	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"

	"github.com/ctlplne/probectl/internal/canary"
	"github.com/ctlplne/probectl/internal/testspec"
	"github.com/ctlplne/probectl/internal/testsync"
)

// voiceType is the canary type that places and answers calls.
const voiceType = "voice"

// callPort is a UDP port that call tests name, and how its answers are marked.
type callPort struct{ port, dscp int }

// callDesk holds the ports on which this agent answers the calls of the other
// agents of its tenant: those that the tests of the applied bundle name, and
// only for as long as they do.
type callDesk struct {
	mu   sync.Mutex
	key  []byte
	open map[callPort]*canary.VoiceAnswerer
}

// take opens the ports in want and closes every other one. It returns where it
// began to listen, and why a port could not be opened.
func (d *callDesk) take(host string, key []byte, want map[callPort]bool) (opened []string, failed map[callPort]error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for at, line := range d.open {
		if !want[at] || !bytes.Equal(d.key, key) {
			line.Close()
			delete(d.open, at)
		}
	}
	d.key = key
	failed = map[callPort]error{}
	for at := range want {
		if d.open[at] != nil {
			continue
		}
		line, err := canary.AnswerCalls(host, at.port, at.dscp, key)
		if err != nil {
			failed[at] = err
			continue
		}
		if d.open == nil {
			d.open = map[callPort]*canary.VoiceAnswerer{}
		}
		d.open[at] = line
		opened = append(opened, line.Addr())
	}
	return opened, failed
}

func (d *callDesk) close() { _, _ = d.take("", nil, nil) }

// answerCalls gets this agent ready for the tests of b in which another agent
// calls it (testspec.MeasureVoice). A test that it cannot answer is refused,
// so that the console says why the calls fail.
func (s *testSyncer) answerCalls(b *testsync.Bundle) []*agentv1.TestRefusal {
	want, tests := map[callPort]bool{}, map[string]callPort{}
	var refused []*agentv1.TestRefusal
	refuse := func(testID, reason string) {
		if s.metrics != nil {
			s.metrics.TestSyncRefused(reason)
		}
		refused = append(refused, &agentv1.TestRefusal{TestId: testID, Reason: reason})
	}
	for _, t := range b.Tests {
		if t.Type != testspec.AgentType || checkTestID(t.ID) != nil {
			continue
		}
		at, err := testspec.ParseAgentTest(t.Target, t.Params)
		if err != nil || !at.Answers(s.host.agentID) {
			continue
		}
		dscp, err := canary.VoiceDSCP(t.Params)
		switch {
		case err != nil || len(b.CallKey) == 0:
			refuse(t.ID, "invalid_test")
		case !s.allowed[voiceType]:
			refuse(t.ID, "type_not_allowed")
		default:
			tests[t.ID] = callPort{port: at.VoicePort, dscp: dscp}
			want[tests[t.ID]] = true
		}
	}
	opened, failed := s.host.calls.take(b.Peers[s.host.agentID], b.CallKey, want)
	for _, address := range opened {
		s.log.Info("test sync: a test calls this agent; answering its tenant's agents", "udp", address)
	}
	for _, t := range b.Tests {
		at, asked := tests[t.ID]
		if !asked || failed[at] == nil {
			continue
		}
		s.log.Warn("test sync: cannot answer the calls of a central test", "test_id", t.ID, "error", failed[at].Error())
		refuse(t.ID, "call_port_unavailable")
	}
	return refused
}
