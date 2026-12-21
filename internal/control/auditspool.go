// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

// Durable audit deferral (FX-48, F33).
//
// A sensitive read served while the writer is fenced leaves its access.read
// event in the per-replica queue (auditdefer.go). With a spool directory the
// event is also sealed and fsynced to an append-only file BEFORE the read is
// served, so a replica that crashes or restarts mid-failover replays the
// event instead of losing it.
//
// Each frame seals its payload under the event tenant's key (tenantcrypto:
// the deployment envelope, or the tenant's own key) with associated data
// binding the spool's random ID, the frame's sequence number, its kind and
// tenant, and the SHA-256 of the previous frame. Changing, reordering,
// splicing or re-attributing a complete frame therefore fails to open on
// replay: the file is kept as .rejected and only the frames before the first
// bad one replay. A frame cut short at the end of a file is a crash during
// its append; that read was never served (it waits for the fsync), so the
// torn frame is skipped. Removing whole frames from the END of a file is not
// detectable without an outside anchor; whoever can write the control
// plane's disk could equally stop the process before the append.

const (
	auditSpoolVersion    = "probectl.audit-spool.v1"
	auditSpoolMaxFrame   = 1 << 20
	auditSpoolStaleClaim = 10 * time.Minute

	metricAuditSpoolRecovered = "probectl_audit_spool_recovered_total"
	metricAuditSpoolRejected  = "probectl_audit_spool_rejected_total"
	metricAuditSpoolFailed    = "probectl_audit_spool_write_failed_total"
)

// errAuditSpoolNeedsKey refuses a spool where tenantcrypto would store
// plaintext (keyless dev): an unsealed spool is neither private nor
// tamper-evident.
var errAuditSpoolNeedsKey = errors.New("the audit spool needs the deployment envelope key")

// auditSpoolFrame is one length-prefixed JSON record of a spool file.
type auditSpoolFrame struct {
	Seq    uint64 `json:"seq"`
	Kind   string `json:"kind"` // "event" or "flushed"
	Tenant string `json:"tenant,omitempty"`
	Prev   string `json:"prev"`
	Sealed string `json:"sealed"`
}

// auditSpoolPayload is what a frame seals.
type auditSpoolPayload struct {
	DeferralID string         `json:"deferral_id,omitempty"`
	Actor      string         `json:"actor,omitempty"`
	Action     string         `json:"action,omitempty"`
	Target     string         `json:"target,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
	At         time.Time      `json:"at"`
	Flushed    uint64         `json:"flushed,omitempty"`
}

// auditSpool is one replica's live spool file plus the directory it shares
// with spools that earlier processes left behind.
type auditSpool struct {
	dir  string
	mu   sync.Mutex
	file *os.File
	id   string
	seq  uint64
	prev []byte
}

// openAuditSpool prepares dir (0700) and refuses to run without a sealing key.
func openAuditSpool(ctx context.Context, dir string) (*auditSpool, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("audit spool directory %q is not absolute", dir)
	}
	probe := []byte(auditSpoolVersion)
	sealed, err := tenantcrypto.Seal(ctx, "", probe, probe)
	if err != nil || sealed == string(probe) {
		return nil, errAuditSpoolNeedsKey
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("audit spool directory: %w", err)
	}
	return &auditSpool{dir: dir}, nil
}

func auditSpoolAAD(id string, seq uint64, kind, tenant, prev string) []byte {
	return []byte(strings.Join([]string{auditSpoolVersion, id, strconv.FormatUint(seq, 10), kind, tenant, prev}, "|"))
}

func auditSpoolGenesis(id string) []byte { return crypto.Hash([]byte(auditSpoolVersion + "|" + id)) }

// append seals ev into the live spool and fsyncs it; ev gains its deferral ID
// and spool sequence. A failed write abandons the file (its intact prefix
// still replays) so a torn frame never sits before a later one.
func (sp *auditSpool) append(ctx context.Context, ev *deferredAuditEvent) error {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if err := sp.ensureFileLocked(); err != nil {
		return err
	}
	if ev.deferralID == "" {
		ev.deferralID = sp.id + ":" + strconv.FormatUint(sp.seq+1, 10)
	}
	payload, err := json.Marshal(auditSpoolPayload{DeferralID: ev.deferralID, Actor: ev.actor,
		Action: ev.action, Target: ev.target, Data: ev.data, At: ev.at})
	if err != nil {
		return err
	}
	seq, err := sp.writeFrameLocked(ctx, "event", ev.tenantID, payload, true)
	if err != nil {
		return err
	}
	ev.spoolSeq = seq
	return nil
}

// markFlushed records that the event at seq reached the audit store. It is
// not fsynced: a lost marker only replays that event once more, under the
// same deferral ID.
func (sp *auditSpool) markFlushed(ctx context.Context, seq uint64, tenant string) error {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.file == nil {
		return nil
	}
	payload, err := json.Marshal(auditSpoolPayload{Flushed: seq, At: time.Now().UTC()})
	if err != nil {
		return err
	}
	_, err = sp.writeFrameLocked(ctx, "flushed", tenant, payload, false)
	return err
}

// resetIfIdle removes the live file once every event in it was flushed. The
// caller holds the queue lock and has seen the queue empty.
func (sp *auditSpool) resetIfIdle() error {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.file == nil {
		return nil
	}
	path := sp.file.Name()
	closeErr := sp.file.Close()
	sp.file, sp.id, sp.seq, sp.prev = nil, "", 0, nil
	if err := os.Remove(path); err != nil {
		return err
	}
	return errors.Join(closeErr, syncDir(sp.dir))
}

func (sp *auditSpool) ensureFileLocked() error {
	if sp.file != nil {
		return nil
	}
	raw, err := crypto.Random(16)
	if err != nil {
		return err
	}
	id := hex.EncodeToString(raw)
	file, err := os.OpenFile(filepath.Join(sp.dir, "audit-spool-"+id+".log"),
		os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if err := syncDir(sp.dir); err != nil {
		file.Close()
		return err
	}
	sp.file, sp.id, sp.seq, sp.prev = file, id, 0, auditSpoolGenesis(id)
	return nil
}

func (sp *auditSpool) writeFrameLocked(ctx context.Context, kind, tenant string, payload []byte, durable bool) (uint64, error) {
	seq := sp.seq + 1
	prev := hex.EncodeToString(sp.prev)
	sealed, err := tenantcrypto.Seal(ctx, tenant, payload, auditSpoolAAD(sp.id, seq, kind, tenant, prev))
	if err != nil {
		return 0, err
	}
	body, err := json.Marshal(auditSpoolFrame{Seq: seq, Kind: kind, Tenant: tenant, Prev: prev, Sealed: sealed})
	if err != nil || len(body) > auditSpoolMaxFrame {
		return 0, errors.Join(err, errors.New("audit spool frame too large"))
	}
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(body)), uint32(len(body)))
	frame = append(frame, body...)
	if _, err := sp.file.Write(frame); err == nil && durable {
		err = sp.file.Sync()
		if err != nil {
			sp.abandonLocked()
			return 0, err
		}
	} else if err != nil {
		sp.abandonLocked()
		return 0, err
	}
	sp.seq, sp.prev = seq, crypto.Hash(body)
	return seq, nil
}

func (sp *auditSpool) abandonLocked() {
	if sp.file != nil {
		_ = sp.file.Close()
	}
	sp.file, sp.id, sp.seq, sp.prev = nil, "", 0, nil
}

// recoverEvents claims every spool file an earlier process left in the
// directory, verifies it, and returns its unflushed events oldest first.
// capacity bounds how many events are taken; a file that does not fit stays
// for a later start. done must be called once the returned events are
// durable again (re-spooled), and removes the claimed files.
func (sp *auditSpool) recoverEvents(ctx context.Context, capacity int) (events []deferredAuditEvent, rejected int, done func() error, err error) {
	sp.mu.Lock()
	live := sp.id
	sp.mu.Unlock()
	entries, err := os.ReadDir(sp.dir)
	if err != nil {
		return nil, 0, nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return spoolModTime(entries[i]).Before(spoolModTime(entries[j])) })
	var claimed []string
	for _, entry := range entries {
		name := entry.Name()
		id, stale, ok := spoolFileID(name, entry)
		if !ok || id == live || (strings.Contains(name, ".replaying") && !stale) {
			continue
		}
		path := filepath.Join(sp.dir, name)
		claim := filepath.Join(sp.dir, "audit-spool-"+id+".replaying")
		if path != claim {
			if os.Rename(path, claim) != nil {
				continue // another replica claimed it first
			}
		}
		fileEvents, intact, rerr := readAuditSpool(ctx, claim, id)
		if rerr != nil {
			return events, rejected, nil, rerr
		}
		if len(events)+len(fileEvents) > capacity {
			// Put it back whole; a later start verifies it again.
			_ = os.Rename(claim, filepath.Join(sp.dir, "audit-spool-"+id+".log"))
			break
		}
		events = append(events, fileEvents...)
		if intact {
			claimed = append(claimed, claim)
			continue
		}
		// Its verified prefix replays; the file stays for investigation.
		rejected++
		if err := os.Rename(claim, filepath.Join(sp.dir, "audit-spool-"+id+".rejected")); err != nil {
			return events, rejected, nil, err
		}
	}
	return events, rejected, func() error {
		var errs []error
		for _, path := range claimed {
			errs = append(errs, os.Remove(path))
		}
		return errors.Join(append(errs, syncDir(sp.dir))...)
	}, nil
}

func spoolModTime(entry os.DirEntry) time.Time {
	info, err := entry.Info()
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

// spoolFileID parses "audit-spool-<32 hex>.log" or ".replaying"; a claim is
// stale once untouched for auditSpoolStaleClaim (its replayer died).
func spoolFileID(name string, entry os.DirEntry) (string, bool, bool) {
	rest, ok := strings.CutPrefix(name, "audit-spool-")
	if !ok {
		return "", false, false
	}
	id, suffix, ok := strings.Cut(rest, ".")
	if !ok || len(id) != 32 || !lowerHexID(id) || (suffix != "log" && suffix != "replaying") {
		return "", false, false
	}
	return id, time.Since(spoolModTime(entry)) > auditSpoolStaleClaim, true
}

func lowerHexID(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// readAuditSpool verifies one file and returns its unflushed events. intact
// is false when a complete frame fails verification: the events before it
// are returned, nothing after it is trusted.
func readAuditSpool(ctx context.Context, path, id string) ([]deferredAuditEvent, bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	reader := bufio.NewReader(file)
	prev := auditSpoolGenesis(id)
	var events []spooledAuditEvent
	flushed := map[uint64]bool{}
	for seq := uint64(1); ; seq++ {
		var size [4]byte
		if _, err := io.ReadFull(reader, size[:]); err != nil {
			// A clean end, or a length cut short by a crash mid-append.
			return unflushed(events, flushed), true, nil
		}
		length := binary.BigEndian.Uint32(size[:])
		if length == 0 || length > auditSpoolMaxFrame {
			return unflushed(events, flushed), false, nil
		}
		body := make([]byte, length)
		if _, err := io.ReadFull(reader, body); err != nil {
			return unflushed(events, flushed), true, nil // torn final frame
		}
		ev, flushedSeq, ok := openAuditSpoolFrame(ctx, id, seq, prev, body)
		if !ok {
			return unflushed(events, flushed), false, nil
		}
		if flushedSeq != 0 {
			flushed[flushedSeq] = true
		} else {
			events = append(events, spooledAuditEvent{seq: seq, event: ev})
		}
		prev = crypto.Hash(body)
	}
}

// openAuditSpoolFrame authenticates one frame against its place in the chain.
func openAuditSpoolFrame(ctx context.Context, id string, seq uint64, prev, body []byte) (deferredAuditEvent, uint64, bool) {
	var frame auditSpoolFrame
	if json.Unmarshal(body, &frame) != nil || frame.Seq != seq || frame.Prev != hex.EncodeToString(prev) ||
		(frame.Kind != "event" && frame.Kind != "flushed") {
		return deferredAuditEvent{}, 0, false
	}
	plain, err := tenantcrypto.Open(ctx, frame.Tenant, frame.Sealed,
		auditSpoolAAD(id, seq, frame.Kind, frame.Tenant, frame.Prev))
	// tenantcrypto.Open returns an unrecognized value as legacy plaintext,
	// unauthenticated; a sealed value never opens to itself.
	if err != nil || string(plain) == frame.Sealed {
		return deferredAuditEvent{}, 0, false
	}
	var payload auditSpoolPayload
	if json.Unmarshal(plain, &payload) != nil {
		return deferredAuditEvent{}, 0, false
	}
	if frame.Kind == "flushed" {
		return deferredAuditEvent{}, payload.Flushed, payload.Flushed != 0 && payload.Flushed < seq
	}
	return deferredAuditEvent{tenantID: frame.Tenant, actor: payload.Actor, action: payload.Action,
		target: payload.Target, data: payload.Data, at: payload.At, deferralID: payload.DeferralID,
		recovered: true}, 0, payload.DeferralID != ""
}

// spooledAuditEvent is an event with the frame sequence its flushed marker
// names.
type spooledAuditEvent struct {
	seq   uint64
	event deferredAuditEvent
}

func unflushed(events []spooledAuditEvent, flushed map[uint64]bool) []deferredAuditEvent {
	var out []deferredAuditEvent
	for _, spooled := range events {
		if !flushed[spooled.seq] {
			out = append(out, spooled.event)
		}
	}
	return out
}

// syncDir makes a created or removed directory entry durable.
func syncDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}

// WithAuditSpool makes deferred sensitive-read audit events durable in dir,
// replaying first what an earlier process left there. Startup fails rather
// than run with less durability than the operator configured: without the
// envelope key, or with a spool that cannot be read or re-sealed.
func (s *Server) WithAuditSpool(ctx context.Context, dir string) error {
	spool, err := openAuditSpool(ctx, dir)
	if err != nil {
		return err
	}
	events, rejected, done, err := spool.recoverEvents(ctx, deferredAuditMaxQueue-s.deferredAudit.pending())
	if err != nil {
		return fmt.Errorf("audit spool recovery: %w", err)
	}
	if rejected > 0 {
		s.metrics.Counter(metricAuditSpoolRejected, "").Add(uint64(rejected))
		s.log.Error("audit spool file failed verification; its verified frames replay and the file is kept as .rejected for investigation",
			"files", rejected, "dir", dir)
	}
	// Re-seal each recovered event into this process's spool before the old
	// files go, keeping its deferral ID, so a second crash still loses nothing.
	for _, ev := range events {
		admitted, err := s.deferredAudit.push(ctx, ev, spool)
		if err != nil || !admitted {
			return errors.Join(errors.New("audit spool recovery: a recovered event could not be queued again"), err)
		}
	}
	if err := done(); err != nil {
		return fmt.Errorf("audit spool recovery: %w", err)
	}
	if len(events) > 0 {
		s.metrics.Counter(metricAuditSpoolRecovered, "").Add(uint64(len(events)))
		s.log.Info("deferred audit events recovered from the spool; they are appended once the writer accepts writes",
			"count", len(events))
	}
	s.auditSpool = spool
	return nil
}
