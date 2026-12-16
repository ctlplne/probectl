// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// ErrBufferFull is returned by Enqueue when the buffer is at capacity (the
// control plane has been unreachable long enough to fill it). The caller sheds
// the newest result — bounded backpressure that keeps probing from growing
// unboundedly while offline.
var ErrBufferFull = errors.New("agent: store-and-forward buffer full")

const bufferFileName = "buffer.log"

// quarantineFileName is the sidecar beside the buffer that holds poison frames
// pulled out of the FIFO (ING-28). A single undecodable head frame otherwise
// wedges the drain forever — frameToRequest can never convert it, so the good
// prefix stays empty and draining never progresses. Rather than destroy the
// bytes, QuarantineHead moves them here (same length-prefixed format as
// buffer.log) so the good frames behind it can drain and the poison frame is
// preserved for offline inspection.
const quarantineFileName = "quarantine.log"

// maxFrameLen bounds the length prefix readFrame will honor before allocating
// (RESIL-006). A corrupt or maliciously-large length prefix (a crash-torn tail,
// or a tampered buffer file on a customer host) would otherwise request up to
// ~4 GiB from a single uint32, OOM-ing the agent. Result payloads are small
// (protobuf probe results); 8 MiB is far above any legitimate frame, so an
// over-cap length is treated as a torn tail, not honored.
const maxFrameLen = 8 << 20 // 8 MiB

// ErrFrameTooLarge marks a length prefix that exceeds maxFrameLen. readAll
// treats it like any read error: the readable log ends there (torn tail).
var ErrFrameTooLarge = errors.New("agent: buffer frame length exceeds cap (corrupt/torn tail)")

// Buffer is a disk-backed, bounded, FIFO store-and-forward queue of result
// payloads. Results accumulate while the control plane is unreachable and drain
// in order on reconnect. The on-disk file holds exactly the undrained records as
// length-prefixed frames: [uint32 big-endian length][payload].
type Buffer struct {
	mu          sync.Mutex
	path        string
	maxRecords  int
	maxBytes    int64 // RESIL-009: on-disk byte cap (0 = unbounded by bytes)
	fsync       bool
	count       int
	bytes       int64 // current on-disk footprint (frame headers + payloads)
	dropped     uint64
	quarantined uint64 // ING-28: undecodable head frames sidelined out of the FIFO
}

// frameOverhead is the per-frame length-prefix header byte count (RESIL-009).
const frameOverhead = 4

// defaultMaxBytes bounds the buffer's on-disk footprint (RESIL-009). At the
// default 10000 records this caps the worst case at 256 MiB even before the
// record count fills — guarding against ENOSPC from many large frames.
const defaultMaxBytes = 256 << 20 // 256 MiB

// openBuffer opens (creating if needed) a buffer in dir bounded to maxRecords
// and the default on-disk byte cap. It compacts the file on open, discarding
// any torn tail frame left by a crash.
func openBuffer(dir string, maxRecords int) (*Buffer, error) {
	return OpenBufferWithBytes(dir, maxRecords, defaultMaxBytes)
}

// OpenBufferWithBytes is openBuffer with an explicit on-disk byte cap
// (RESIL-009). maxBytes == 0 uses defaultMaxBytes; maxBytes < 0 disables the
// byte bound (records-only). Enqueue fails closed with ErrBufferFull when
// EITHER the record OR the byte cap would be exceeded, shedding the newest
// result rather than risking ENOSPC.
func OpenBufferWithBytes(dir string, maxRecords int, maxBytes int64) (*Buffer, error) {
	if maxRecords <= 0 {
		maxRecords = 10000
	}
	switch {
	case maxBytes == 0:
		maxBytes = defaultMaxBytes
	case maxBytes < 0:
		maxBytes = 0 // 0 internally means "no byte bound"
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		// The default lives under /var/lib, which a packaged agent owns and a
		// laptop or unprivileged run cannot write: name the setting to change.
		return nil, fmt.Errorf("agent: buffer dir: %w (set buffer.dir in the agent config to a directory this user can write)", err)
	}
	b := &Buffer{path: filepath.Join(dir, bufferFileName), maxRecords: maxRecords, maxBytes: maxBytes, fsync: true}
	frames, err := b.readAll()
	if err != nil {
		return nil, err
	}
	if err := b.rewriteLocked(frames); err != nil {
		return nil, err
	}
	return b, nil
}

// Enqueue appends a payload, returning ErrBufferFull when at capacity (record
// OR byte cap).
func (b *Buffer) Enqueue(payload []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	frameSize := int64(frameOverhead + len(payload))
	if b.count >= b.maxRecords || (b.maxBytes > 0 && b.bytes+frameSize > b.maxBytes) {
		b.dropped++
		return ErrBufferFull
	}
	f, err := os.OpenFile(b.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("agent: buffer open: %w", err)
	}
	defer f.Close()
	if err := writeFrame(f, payload); err != nil {
		return err
	}
	if b.fsync {
		if err := f.Sync(); err != nil {
			return fmt.Errorf("agent: buffer sync: %w", err)
		}
	}
	b.count++
	b.bytes += frameSize
	return nil
}

// Drain sends undrained records FIFO via send, stopping at the first send error
// or when ctx is canceled, then compacts the file to keep only the records that
// were NOT sent (plus any appended concurrently). It returns the number sent and
// the send error, if any. Enqueue is allowed during the (lock-free) send phase.
func (b *Buffer) Drain(ctx context.Context, send func([]byte) error) (int, error) {
	b.mu.Lock()
	frames, err := b.readAll()
	b.mu.Unlock()
	if err != nil {
		return 0, err
	}

	sent := 0
	var sendErr error
	for _, fr := range frames {
		if ctx.Err() != nil {
			sendErr = ctx.Err()
			break
		}
		if e := send(fr); e != nil {
			sendErr = e
			break
		}
		sent++
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	cur, err := b.readAll()
	if err != nil {
		return sent, err
	}
	if sent > len(cur) {
		sent = len(cur)
	}
	if err := b.rewriteLocked(cur[sent:]); err != nil {
		return sent, err
	}
	return sent, sendErr
}

// Len returns the number of undrained records.
func (b *Buffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.count
}

// Dropped returns the number of records shed due to overflow (record OR byte cap).
func (b *Buffer) Dropped() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dropped
}

// Bytes returns the current on-disk footprint of undrained records, including
// per-frame headers (RESIL-009). Useful for a low-disk gauge.
func (b *Buffer) Bytes() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.bytes
}

// NearFull reports whether the buffer has crossed the given fraction (0..1) of
// EITHER its record or byte cap — a low-disk / impending-overflow early warning
// (RESIL-009). With the byte bound disabled (maxBytes == 0) only the record cap
// is considered.
func (b *Buffer) NearFull(frac float64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.maxRecords > 0 && float64(b.count) >= frac*float64(b.maxRecords) {
		return true
	}
	if b.maxBytes > 0 && float64(b.bytes) >= frac*float64(b.maxBytes) {
		return true
	}
	return false
}

// peekAll returns all undrained records without removing them. With Remove this
// supports at-least-once forwarding: send a batch, get the control plane's ack,
// then remove exactly that many — a failure mid-batch retains everything to retry.
func (b *Buffer) peekAll() ([][]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.readAll()
}

// PeekBatch returns the FIFO prefix bounded by record count and encoded bytes.
// It is the reconnect-storm drain path: an agent with a full disk buffer should
// never read/convert/stream the whole file in one allocation. If the first frame
// itself exceeds maxBytes it is still returned so a valid large frame cannot
// wedge the queue forever.
func (b *Buffer) PeekBatch(maxRecords int, maxBytes int64) ([][]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if maxRecords <= 0 && maxBytes <= 0 {
		return b.readAll()
	}
	f, err := os.Open(b.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("agent: buffer read: %w", err)
	}
	defer f.Close()
	var frames [][]byte
	var total int64
	for maxRecords <= 0 || len(frames) < maxRecords {
		fr, err := readFrame(f)
		if err != nil {
			break // io.EOF or a torn tail
		}
		frameSize := int64(frameOverhead + len(fr))
		if maxBytes > 0 && len(frames) > 0 && total+frameSize > maxBytes {
			break
		}
		frames = append(frames, fr)
		total += frameSize
	}
	return frames, nil
}

// Remove drops the first n records (FIFO), keeping any appended since the Peek.
func (b *Buffer) Remove(n int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	cur, err := b.readAll()
	if err != nil {
		return err
	}
	if n > len(cur) {
		n = len(cur)
	}
	return b.rewriteLocked(cur[n:])
}

// QuarantineHead removes the oldest (head) frame from the live buffer and
// appends it, verbatim, to the sidecar quarantine file beside buffer.log
// (ING-28). It is the escape hatch for a poison head frame that frameToRequest
// can never decode: without it, the empty good-prefix makes drainOnce a no-op
// and, once the buffer fills, every new result is shed with ErrBufferFull.
// Removing exactly the head frame lets the good frames behind it drain, while
// the sidecar preserves the bytes for offline inspection rather than destroying
// tenant data. It returns the number of bytes quarantined (0 when the buffer is
// empty). The sidecar is written before the head is dropped, so a sidecar write
// failure fails closed (the frame is retained) rather than silently losing it.
func (b *Buffer) QuarantineHead() (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cur, err := b.readAll()
	if err != nil {
		return 0, err
	}
	if len(cur) == 0 {
		return 0, nil
	}
	head := cur[0]
	if err := b.appendQuarantineLocked(head); err != nil {
		return 0, err
	}
	if err := b.rewriteLocked(cur[1:]); err != nil {
		return 0, err
	}
	b.quarantined++
	return len(head), nil
}

// Quarantined returns the number of poison head frames sidelined to the
// quarantine sidecar since the buffer was opened (ING-28).
func (b *Buffer) Quarantined() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.quarantined
}

// appendQuarantineLocked appends one frame to the quarantine sidecar using the
// same length-prefixed format as buffer.log. The caller holds b.mu.
func (b *Buffer) appendQuarantineLocked(frame []byte) error {
	qpath := filepath.Join(filepath.Dir(b.path), quarantineFileName)
	f, err := os.OpenFile(qpath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("agent: quarantine open: %w", err)
	}
	defer f.Close()
	if err := writeFrame(f, frame); err != nil {
		return err
	}
	if b.fsync {
		if err := f.Sync(); err != nil {
			return fmt.Errorf("agent: quarantine sync: %w", err)
		}
	}
	return nil
}

// readAll reads every readable frame from the buffer file. A torn tail frame
// (crash mid-append) ends the readable log.
func (b *Buffer) readAll() ([][]byte, error) {
	f, err := os.Open(b.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("agent: buffer read: %w", err)
	}
	defer f.Close()
	var frames [][]byte
	for {
		fr, err := readFrame(f)
		if err != nil {
			break // io.EOF or a torn tail
		}
		frames = append(frames, fr)
	}
	return frames, nil
}

// rewriteLocked atomically replaces the buffer file with frames and updates count.
func (b *Buffer) rewriteLocked(frames [][]byte) error {
	tmp := b.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("agent: buffer rewrite: %w", err)
	}
	for _, fr := range frames {
		if err := writeFrame(f, fr); err != nil {
			_ = f.Close()
			return err
		}
	}
	if b.fsync {
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return fmt.Errorf("agent: buffer sync: %w", err)
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, b.path); err != nil {
		return fmt.Errorf("agent: buffer rename: %w", err)
	}
	b.count = len(frames)
	var total int64
	for _, fr := range frames {
		total += int64(frameOverhead + len(fr))
	}
	b.bytes = total
	return nil
}

func writeFrame(w io.Writer, payload []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("agent: buffer write header: %w", err)
	}
	if _, err := w.Write(payload); err != nil {
		return fmt.Errorf("agent: buffer write payload: %w", err)
	}
	return nil
}

func readFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	// RESIL-006: bound the allocation. A corrupt length prefix (e.g. 0xFFFFFFFF)
	// must not drive a multi-GiB make() and OOM the agent — treat an over-cap
	// length as a torn tail (the caller stops reading on any error).
	if n > maxFrameLen {
		return nil, ErrFrameTooLarge
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}
