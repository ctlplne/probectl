// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/ctlplne/probectl/internal/crypto"
	ebpfv1 "github.com/ctlplne/probectl/internal/gen/probectl/ebpf/v1"
)

// Durable flush (FX-48, F11).
//
// When a flush cannot be delivered because the bus is away, or at shutdown for
// any reason, its flows, service edges and L7 calls used to be counted and
// lost. With spool_dir set, that batch is written to an owner-only file with
// an fsync. Every later flush, and the next start, re-emits it through the
// same emitter before new data until the bus takes it: the tenant check,
// the record bound and the publish verification apply again, and L7 calls
// are minimized again under the capture mode current at replay, so a
// tightened floor still holds. Delivery is at-least-once: a batch whose bus
// flush timed out after some records landed may arrive twice.
//
// The service map travels as a cumulative snapshot, so a spooled batch's
// edges replay only before this process has published anything; afterwards
// they would roll the map back, and only its flows and L7 calls replay.

const (
	flushSpoolVersion  = 1
	flushSpoolMaxBytes = 64 << 20
)

// spooledFlush is one undelivered batch.
type spooledFlush struct {
	Version int             `json:"v"`
	Tenant  string          `json:"tenant"`
	Saved   time.Time       `json:"saved"`
	Flows   []Flow          `json:"flows,omitempty"`
	Edges   []ServiceEdge   `json:"edges,omitempty"`
	L7      []spooledL7Call `json:"l7,omitempty"`
}

// spooledL7Call carries an L7 record whose DNS features (a protobuf message)
// travel as protojson; this DNS field shadows the embedded one.
type spooledL7Call struct {
	L7Record
	DNS json.RawMessage `json:"DNS,omitempty"`
}

// flushSpool is the agent's directory of undelivered batches. The file names
// say "final-flush" because only shutdown batches were kept at first, and an
// agent must still deliver what the version before it saved.
type flushSpool struct{ dir string }

// openFlushSpool prepares dir (0700).
func openFlushSpool(dir string) (*flushSpool, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("ebpf: spool_dir %q is not absolute", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("ebpf: spool_dir: %w", err)
	}
	return &flushSpool{dir: dir}, nil
}

// save writes one batch atomically (temporary file, fsync, rename, directory
// fsync). It refuses a batch that would take the spool past its bound.
func (s *flushSpool) save(tenant string, flows []Flow, edges []ServiceEdge, l7 []L7Record) error {
	batch := spooledFlush{Version: flushSpoolVersion, Tenant: tenant, Saved: time.Now().UTC(),
		Flows: flows, Edges: edges}
	for _, record := range l7 {
		call := spooledL7Call{L7Record: record}
		if record.DNS != nil {
			raw, err := protojson.Marshal(record.DNS)
			if err != nil {
				return err
			}
			call.DNS = raw
		}
		call.L7Record.DNS = nil
		batch.L7 = append(batch.L7, call)
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return err
	}
	used, err := s.size()
	if err != nil {
		return err
	}
	if used+int64(len(body)) > flushSpoolMaxBytes {
		return fmt.Errorf("ebpf: the flush spool would exceed %d bytes", flushSpoolMaxBytes)
	}
	raw, err := crypto.Random(8)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("final-flush-%020d-%s.json", time.Now().UnixNano(), hex.EncodeToString(raw))
	tmp := filepath.Join(s.dir, name+".tmp")
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(body); err != nil {
		file.Close()
		return errors.Join(err, os.Remove(tmp))
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, name)); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	return syncSpoolDir(s.dir)
}

// pending lists saved batches oldest first.
func (s *flushSpool) pending() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "final-flush-") && strings.HasSuffix(name, ".json") && entry.Type().IsRegular() {
			paths = append(paths, filepath.Join(s.dir, name))
		}
	}
	sort.Strings(paths)
	return paths, nil
}

func (s *flushSpool) size() (int64, error) {
	paths, err := s.pending()
	if err != nil {
		return 0, err
	}
	var total int64
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return 0, err
		}
		total += info.Size()
	}
	return total, nil
}

// load reads one batch back into the agent's types.
func (s *flushSpool) load(path string) (spooledFlush, []L7Record, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return spooledFlush{}, nil, err
	}
	var batch spooledFlush
	if err := json.Unmarshal(body, &batch); err != nil || batch.Version != flushSpoolVersion {
		return spooledFlush{}, nil, errors.Join(errors.New("ebpf: unreadable spooled flush"), err)
	}
	calls := make([]L7Record, 0, len(batch.L7))
	for _, call := range batch.L7 {
		record := call.L7Record
		if len(call.DNS) > 0 {
			record.DNS = &ebpfv1.DNSFeatures{}
			if err := protojson.Unmarshal(call.DNS, record.DNS); err != nil {
				return spooledFlush{}, nil, fmt.Errorf("ebpf: unreadable spooled DNS features: %w", err)
			}
		}
		calls = append(calls, record)
	}
	return batch, calls, nil
}

// reject keeps an unusable batch for inspection without replaying it again.
func (s *flushSpool) reject(path string) error {
	return os.Rename(path, strings.TrimSuffix(path, ".json")+".rejected")
}

func syncSpoolDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}

// spoolFlush keeps an undelivered batch until the bus takes it.
func (a *Agent) spoolFlush(flows []Flow, edges []ServiceEdge, l7calls []L7Record) {
	if err := a.spool.save(a.cfg.TenantID, flows, edges, l7calls); err != nil {
		a.spoolDropped.Add(1)
		a.log.Error("undelivered flush could not be spooled; it is lost",
			"error", err, "flows", len(flows), "edges", len(edges), "l7_calls", len(l7calls))
		return
	}
	a.spooledFlushes.Add(1)
	a.log.Warn("undelivered flush spooled; it goes out before anything new once the bus is back",
		"dir", a.spool.dir, "flows", len(flows), "edges", len(edges), "l7_calls", len(l7calls))
}

// replaySpool re-emits saved batches oldest first and stops at the first one
// the bus does not take. It reports how that went, so the flush behind it does
// not wait for an absent bus a second time.
func (a *Agent) replaySpool(ctx context.Context) publishOutcome {
	if a.spool == nil {
		return publishDelivered
	}
	paths, err := a.spool.pending()
	if err != nil {
		a.log.Error("flush spool unreadable", "error", err)
		return publishDelivered
	}
	for _, path := range paths {
		batch, l7calls, err := a.spool.load(path)
		if err == nil && batch.Tenant != a.cfg.TenantID {
			err = fmt.Errorf("ebpf: spooled flush belongs to tenant %q, not the bound tenant", batch.Tenant)
		}
		if err != nil {
			// Fail closed (docs/guardrails.md G7-1): never publish a batch this
			// agent cannot vouch for; keep it for inspection.
			a.spoolDropped.Add(1)
			a.log.Error("spooled flush refused and kept as .rejected", "file", filepath.Base(path), "error", err,
				"reject_error", a.spool.reject(path))
			continue
		}
		flows, edges := a.restampSpooled(batch.Flows), batch.Edges
		if a.publishBatches.Load() > 0 {
			edges = nil // a newer service-map snapshot is already out
		}
		l7calls = a.reminimize(a.restampSpooledL7(l7calls))
		if err := a.emitter.Emit(ctx, flows, edges, l7calls); err != nil {
			a.publishFailed.Add(1)
			a.publishDegrade.Store(true)
			a.log.Error("spooled flush not delivered; kept for the next flush", "error", err)
			return publishBusAway
		}
		if outcome := a.verifyPublished(ctx, len(flows), len(edges), len(l7calls)); outcome != publishDelivered {
			return outcome
		}
		if err := os.Remove(path); err != nil {
			a.log.Error("delivered spooled flush could not be removed; it may be delivered again", "error", err)
			return publishDelivered
		}
		a.spoolReplayed.Add(1)
		a.log.Info("spooled flush delivered", "saved", batch.Saved, "flows", len(flows),
			"edges", len(edges), "l7_calls", len(l7calls))
	}
	return publishDelivered
}

// restampSpooled applies observe's identity rule: records carry the running
// collector's registered identity.
func (a *Agent) restampSpooled(flows []Flow) []Flow {
	for i := range flows {
		flows[i].AgentID = a.cfg.identity()
	}
	return flows
}

func (a *Agent) restampSpooledL7(calls []L7Record) []L7Record {
	for i := range calls {
		calls[i].AgentID = a.cfg.identity()
	}
	return calls
}
