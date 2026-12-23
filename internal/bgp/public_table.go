// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bgp

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
)

// A public route table is one long compressed file, and finding a prefix in it takes a pass
// over all of it: more than a minute. The first pass therefore lays the table out again, in
// blocks with an index, and every later question reads a few blocks. The records stay as the
// archive had them.
const (
	publicTableFormat    = "probectl-route-table-1"
	publicTableBlockSize = 256 << 10
	publicTableEntrySize = 29

	publicTableHeaderFile = "table.json"
	publicTableIndexFile  = "table.index"
	publicTableRoutesFile = "table.routes"
)

var errPublicTable = errors.New("bgp: no usable route table index")

// publicTableHeader is written last: a table without one is not finished.
type publicTableHeader struct {
	Format  string       `json:"format"`
	Archive string       `json:"archive_sha256"` // the archive it was made from
	Peers   MRTPeerIndex `json:"peers"`
	Bytes   int64        `json:"bytes"`
	Records int64        `json:"records"`
	// Routes holds how many IPv4 and IPv6 routes each peer has.
	Routes [][2]int `json:"routes"`
	// Blocks holds where each block begins in the routes file, and at last where the file ends.
	Blocks  []int64 `json:"blocks"`
	Entries int64   `json:"entries"`
}

// publicTableEntry says where a route's record is. IPv4 addresses are in their IPv6 form, so
// that one order serves both families.
type publicTableEntry struct {
	address       [16]byte
	bits          uint8
	block, offset uint32
	record        uint32 // the record's number in the archive
}

func newPublicTableEntry(route netip.Prefix) publicTableEntry {
	bits := route.Bits()
	if route.Addr().Is4() {
		bits += 96
	}
	return publicTableEntry{address: route.Addr().As16(), bits: uint8(bits)}
}

func (e publicTableEntry) compare(other publicTableEntry) int {
	return cmp.Or(bytes.Compare(e.address[:], other.address[:]), cmp.Compare(e.bits, other.bits), cmp.Compare(e.record, other.record))
}

// within reports whether the entry's route is the prefix or a part of it.
func (e publicTableEntry) within(prefix publicTableEntry) bool {
	return e.bits >= prefix.bits && netip.PrefixFrom(netip.AddrFrom16(prefix.address), int(prefix.bits)).Contains(netip.AddrFrom16(e.address))
}

func (e publicTableEntry) append(raw []byte) []byte {
	raw = append(append(raw, e.address[:]...), e.bits)
	raw = binary.BigEndian.AppendUint32(raw, e.block)
	raw = binary.BigEndian.AppendUint32(raw, e.offset)
	return binary.BigEndian.AppendUint32(raw, e.record)
}

func parsePublicTableEntry(raw []byte) publicTableEntry {
	return publicTableEntry{address: [16]byte(raw[:16]), bits: raw[16], block: binary.BigEndian.Uint32(raw[17:21]),
		offset: binary.BigEndian.Uint32(raw[21:25]), record: binary.BigEndian.Uint32(raw[25:29])}
}

// publicTableWriter lays the routes out while the archive is read.
type publicTableWriter struct {
	routes  *bufio.Writer
	squeeze *gzip.Writer
	header  publicTableHeader
	entries []publicTableEntry
	block   []byte
	written int64
}

func (w *publicTableWriter) Write(raw []byte) (int, error) {
	n, err := w.routes.Write(raw)
	w.written += int64(n)
	return n, err
}

func (w *publicTableWriter) add(rib MRTRIBRecord, raw []byte) error {
	if len(w.block) > 0 && len(w.block)+len(raw) > publicTableBlockSize {
		if err := w.flush(); err != nil {
			return err
		}
	}
	entry := newPublicTableEntry(rib.Entries[0].Route.Prefix)
	entry.block, entry.offset, entry.record = uint32(len(w.header.Blocks)), uint32(len(w.block)), uint32(rib.ArchiveRecord)
	w.entries = append(w.entries, entry)
	w.block = append(w.block, raw...)
	return nil
}

func (w *publicTableWriter) flush() error {
	w.header.Blocks = append(w.header.Blocks, w.written)
	w.squeeze.Reset(w)
	_, err := w.squeeze.Write(w.block)
	w.block = w.block[:0]
	if err := errors.Join(err, w.squeeze.Close()); err != nil {
		return errors.Join(errPublicTable, err)
	}
	return nil
}

// buildPublicTable reads a whole archive, which validates it, and lays it out in directory.
func buildPublicTable(ctx context.Context, archive io.Reader, budget MRTArchiveBudget, policy PublicVisibilityBaselinePolicy, directory, digest string) error {
	work, err := newVisibilityBaselineWork(policy, nil)
	if err != nil {
		return err
	}
	stage, err := os.MkdirTemp(directory, ".table-")
	if err != nil {
		return errors.Join(errPublicTable, err)
	}
	defer os.RemoveAll(stage)
	routes, err := os.Create(filepath.Join(stage, publicTableRoutesFile))
	if err != nil {
		return errors.Join(errPublicTable, err)
	}
	defer routes.Close()
	squeeze, err := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
	if err != nil {
		return err
	}
	writer := publicTableWriter{routes: bufio.NewWriterSize(routes, 1<<20), squeeze: squeeze,
		header: publicTableHeader{Format: publicTableFormat, Archive: digest}}
	baseline, err := stageMRTBaselineRecords(ctx, archive, budget, func(ctx context.Context, index MRTPeerIndex, rib MRTRIBRecord, raw []byte) error {
		if len(rib.Entries) == 0 {
			return ctx.Err()
		}
		if err := work.countRoutes(ctx, index, rib); err != nil {
			return err
		}
		return writer.add(rib, raw)
	})
	if err != nil {
		return err
	}
	if len(writer.block) > 0 {
		err = writer.flush()
	}
	writer.header.Blocks = append(writer.header.Blocks, writer.written)
	if err := errors.Join(err, writer.routes.Flush(), routes.Close()); err != nil {
		return errors.Join(errPublicTable, err)
	}
	writer.header.Peers, writer.header.Bytes, writer.header.Records = baseline.PeerIndex, baseline.Bytes, baseline.Records
	writer.header.Routes = make([][2]int, len(baseline.PeerIndex.Peers))
	for i := range work.peers {
		writer.header.Routes[i] = work.peers[i].counts
	}
	return writer.finish(stage, directory)
}

func (w *publicTableWriter) finish(stage, directory string) error {
	slices.SortFunc(w.entries, publicTableEntry.compare)
	w.header.Entries = int64(len(w.entries))
	index, err := os.Create(filepath.Join(stage, publicTableIndexFile))
	if err != nil {
		return errors.Join(errPublicTable, err)
	}
	defer index.Close()
	buffered := bufio.NewWriterSize(index, 1<<20)
	var raw []byte
	for _, entry := range w.entries {
		raw = entry.append(raw[:0])
		if _, err := buffered.Write(raw); err != nil {
			return errors.Join(errPublicTable, err)
		}
	}
	header, err := json.Marshal(w.header)
	if err := errors.Join(err, buffered.Flush(), index.Close(), os.WriteFile(filepath.Join(stage, publicTableHeaderFile), header, 0o600)); err != nil {
		return errors.Join(errPublicTable, err)
	}
	for _, name := range []string{publicTableRoutesFile, publicTableIndexFile, publicTableHeaderFile} { // the header last
		if err := os.Rename(filepath.Join(stage, name), filepath.Join(directory, name)); err != nil {
			return errors.Join(errPublicTable, err)
		}
	}
	return nil
}

// publicTable answers from a laid-out table.
type publicTable struct {
	header        publicTableHeader
	index, routes *os.File
}

func openPublicTable(directory, digest string) (*publicTable, error) {
	raw, err := os.ReadFile(filepath.Join(directory, publicTableHeaderFile))
	if err != nil {
		return nil, errors.Join(errPublicTable, err)
	}
	table := &publicTable{}
	if err := json.Unmarshal(raw, &table.header); err != nil {
		return nil, errors.Join(errPublicTable, err)
	}
	h := table.header
	if h.Format != publicTableFormat || h.Archive != digest || len(h.Blocks) == 0 || len(h.Routes) != len(h.Peers.Peers) || h.Entries < 0 {
		return nil, errPublicTable
	}
	if table.index, err = os.Open(filepath.Join(directory, publicTableIndexFile)); err == nil {
		table.routes, err = os.Open(filepath.Join(directory, publicTableRoutesFile))
	}
	if err == nil {
		err = table.sized()
	}
	if err != nil {
		table.close()
		return nil, errors.Join(errPublicTable, err)
	}
	return table, nil
}

func (t *publicTable) sized() error {
	index, err := t.index.Stat()
	if err != nil {
		return err
	}
	routes, err := t.routes.Stat()
	if err != nil {
		return err
	}
	if index.Size() != t.header.Entries*publicTableEntrySize || routes.Size() != t.header.Blocks[len(t.header.Blocks)-1] {
		return errPublicTable
	}
	return nil
}

func (t *publicTable) close() {
	for _, file := range []*os.File{t.index, t.routes} {
		if file != nil {
			_ = file.Close()
		}
	}
}

func (t *publicTable) entry(at int64) (publicTableEntry, error) {
	var raw [publicTableEntrySize]byte
	if _, err := t.index.ReadAt(raw[:], at*publicTableEntrySize); err != nil {
		return publicTableEntry{}, errors.Join(errPublicTable, err)
	}
	return parsePublicTableEntry(raw[:]), nil
}

// first is where a prefix is in the index, or would be.
func (t *publicTable) first(want publicTableEntry) (int64, error) {
	var failed error
	at := sort.Search(int(t.header.Entries), func(i int) bool {
		if failed != nil {
			return true
		}
		entry, err := t.entry(int64(i))
		failed = err
		return err == nil && entry.compare(want) >= 0
	})
	return int64(at), failed
}

// exactly lists the records of one prefix.
func (t *publicTable) exactly(prefix netip.Prefix) ([]publicTableEntry, error) {
	want := newPublicTableEntry(prefix)
	at, err := t.first(want)
	var out []publicTableEntry
	for ; err == nil && at < t.header.Entries; at++ {
		var entry publicTableEntry
		if entry, err = t.entry(at); err == nil && (entry.bits != want.bits || entry.address != want.address) {
			break
		}
		out = append(out, entry)
	}
	return out, err
}

// find lists the records of a prefix and of the routes inside it, as many as are followed and
// one more, which tells that there are more.
func (t *publicTable) find(ctx context.Context, prefix netip.Prefix) ([]publicTableEntry, error) {
	want := newPublicTableEntry(prefix)
	at, failed := t.first(want)
	var out []publicTableEntry
	for inside := 0; failed == nil && at < t.header.Entries && inside <= maxMoreSpecifics; at++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, err := t.entry(at)
		if err != nil {
			return nil, err
		}
		if !entry.within(want) {
			break
		}
		if entry.bits > want.bits {
			inside++
		}
		out = append(out, entry)
	}
	return out, failed
}

// read answers for the watched prefixes exactly as a pass over the archive would.
func (t *publicTable) read(ctx context.Context, budget MRTArchiveBudget, policy PublicVisibilityBaselinePolicy, prefixes []netip.Prefix) (PublicVisibilityBaseline, error) {
	work, err := newVisibilityBaselineWork(policy, prefixes)
	if err != nil {
		return PublicVisibilityBaseline{}, err
	}
	var found []publicTableEntry
	for _, prefix := range prefixes {
		entries, err := t.find(ctx, prefix)
		if err != nil {
			return PublicVisibilityBaseline{}, err
		}
		found = append(found, entries...)
	}
	for larger := range work.around {
		entries, err := t.exactly(larger)
		if err != nil {
			return PublicVisibilityBaseline{}, err
		}
		found = append(found, entries...)
	}
	slices.SortFunc(found, func(a, b publicTableEntry) int { return cmp.Compare(a.record, b.record) })
	found = slices.CompactFunc(found, func(a, b publicTableEntry) bool { return a.record == b.record })
	if err := t.records(ctx, budget, found, func(rib MRTRIBRecord) error { return work.keep(ctx, t.header.Peers, rib) }); err != nil {
		return PublicVisibilityBaseline{}, err
	}
	work.peers = make([]visibilityBaselinePeer, len(t.header.Routes))
	for i, counts := range t.header.Routes {
		work.peers[i].counts = counts
	}
	return work.complete(ctx, MRTBaseline{PeerIndex: t.header.Peers, Bytes: t.header.Bytes, Records: t.header.Records}, policy)
}

// records decodes the found records in the order of the archive.
func (t *publicTable) records(ctx context.Context, budget MRTArchiveBudget, found []publicTableEntry, use func(MRTRIBRecord) error) error {
	block, loaded := []byte(nil), -1
	for _, entry := range found {
		if loaded != int(entry.block) {
			var err error
			if block, err = t.block(int(entry.block)); err != nil {
				return err
			}
			loaded = int(entry.block)
		}
		raw, err := publicTableRecord(block, int(entry.offset))
		if err != nil {
			return err
		}
		rib, err := decodeMRTRIB(ctx, raw, len(t.header.Peers.Peers), budget.Frame, true)
		if err != nil {
			return err
		}
		if len(rib.Entries) == 0 {
			return errPublicTable
		}
		rib.ArchiveRecord = int64(entry.record)
		if err := use(rib); err != nil {
			return err
		}
	}
	return nil
}

func (t *publicTable) block(number int) ([]byte, error) {
	if number+1 >= len(t.header.Blocks) {
		return nil, errPublicTable
	}
	from, to := t.header.Blocks[number], t.header.Blocks[number+1]
	reader, err := gzip.NewReader(io.NewSectionReader(t.routes, from, to-from))
	if err != nil {
		return nil, errors.Join(errPublicTable, err)
	}
	block, err := io.ReadAll(reader) // its checksum fails on damage
	if err != nil {
		return nil, errors.Join(errPublicTable, err)
	}
	return block, nil
}

func publicTableRecord(block []byte, offset int) ([]byte, error) {
	if offset < 0 || offset > len(block)-mrtCommonHeaderBytes {
		return nil, errPublicTable
	}
	record := block[offset:]
	size := int64(binary.BigEndian.Uint32(record[8:12])) + mrtCommonHeaderBytes
	if size > int64(len(record)) {
		return nil, fmt.Errorf("%w: a record runs past its block", errPublicTable)
	}
	return record[:size], nil
}

// readPublicTable reads a full table, laid out for later questions on the first read. Where
// the layout cannot be written, as in a read-only cache, every read passes over the archive.
func readPublicTable(ctx context.Context, archive *os.File, digest string, budget MRTArchiveBudget,
	policy PublicVisibilityBaselinePolicy, prefixes []netip.Prefix) (PublicVisibilityBaseline, error) {
	directory := filepath.Dir(archive.Name())
	table, err := openPublicTable(directory, digest)
	if err != nil {
		err = buildPublicTable(ctx, bzip2.NewReader(archive), budget, policy, directory, digest)
		if errors.Is(err, errPublicTable) {
			if _, err := archive.Seek(0, io.SeekStart); err != nil {
				return PublicVisibilityBaseline{}, err
			}
			return ReadPublicVisibilityBaseline(ctx, bzip2.NewReader(archive), budget, policy, prefixes)
		}
		if err != nil {
			return PublicVisibilityBaseline{}, err
		}
		if table, err = openPublicTable(directory, digest); err != nil {
			return PublicVisibilityBaseline{}, err
		}
	}
	defer table.close()
	out, err := table.read(ctx, budget, policy, prefixes)
	if errors.Is(err, errPublicTable) { // damaged since: the next read lays it out again
		err = errors.Join(err, os.Remove(filepath.Join(directory, publicTableHeaderFile)))
	}
	return out, err
}

// readPublicUpdates reads one archive of updates. The first read keeps a copy that is quicker
// to unpack, since every newly watched prefix goes over the day's updates again.
func readPublicUpdates(ctx context.Context, archive *os.File, digest string, budget MRTArchiveBudget, stage func(context.Context, MRTUpdate) error) error {
	directory := filepath.Dir(archive.Name())
	quick := filepath.Join(directory, "updates-"+digest+".gz")
	if kept, err := os.Open(quick); err == nil {
		defer kept.Close()
		unpacked, err := gzip.NewReader(kept)
		if err == nil {
			_, _, err = StageMRTUpdates(ctx, bufio.NewReaderSize(unpacked, 1<<20), budget, stage)
		}
		if err != nil && ctx.Err() == nil {
			err = errors.Join(err, os.Remove(quick)) // damaged: the next read unpacks the archive again
		}
		return err
	}
	source := io.Reader(bzip2.NewReader(archive))
	copied, err := os.CreateTemp(directory, ".updates-")
	if err == nil {
		defer os.Remove(copied.Name())
		defer copied.Close()
		if squeeze, err := gzip.NewWriterLevel(copied, gzip.BestSpeed); err == nil {
			if _, _, err := StageMRTUpdates(ctx, io.TeeReader(source, squeeze), budget, stage); err != nil {
				return err
			}
			if err := errors.Join(squeeze.Close(), copied.Close()); err == nil {
				_ = os.Rename(copied.Name(), quick) // without the copy, the next read unpacks the archive again
			}
			return nil
		}
	}
	_, _, err = StageMRTUpdates(ctx, source, budget, stage)
	return err
}
