// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package dnstap

import (
	"encoding/binary"
	"errors"
	"io"
)

// Frame Streams control frame types (the fstrm specification).
const (
	controlAccept = 1
	controlReady  = 4
	controlFinish = 5
)

// ErrStreamEnded marks a live stream that closed without a STOP frame, as a
// resolver restarting does. Everything it sent before is still counted.
var ErrStreamEnded = errors.New("dnstap: live stream ended without a stop frame")

// ServeStream reads one live resolver connection: Frame Streams over a
// socket. A writer that opens with READY (bidirectional, as BIND, Unbound
// and Knot write to a socket) is answered with ACCEPT, and its STOP with
// FINISH; a writer that opens with START is read one way. Each data frame is
// reduced on arrival and its payload cleared at once, so names and addresses
// never outlive the frame. A malformed or oversized frame ends the stream.
func ServeStream(conn io.ReadWriter, observe func(ResolverObservation)) error {
	return serveStream(conn, func(payload []byte) error {
		observation, err := decodeResolverObservation(payload)
		if err == nil {
			observe(observation)
		}
		return err
	})
}

// ServeStreamLookups is ServeStream for a listener that also feeds the DNS
// detectors (FX-48, F37): each selected client response is reduced, under
// key and before the frame is cleared, to a lookup that keeps only the
// client's address, the registered domain and the raw name's features.
func ServeStreamLookups(conn io.ReadWriter, observe func(ResolverObservation), key []byte, lookup func(ResolverLookup)) error {
	return serveStream(conn, func(payload []byte) error {
		observation, question, err := decodeResolverFrame(payload)
		if err != nil {
			return err
		}
		observe(observation)
		if l, ok := reduceLookup(observation, question, key); ok {
			lookup(l)
		}
		return nil
	})
}

// serveStream runs the Frame Streams exchange and hands each data frame's
// payload to handle, clearing it after.
func serveStream(conn io.ReadWriter, handle func(payload []byte) error) error {
	data := make([]byte, maxData)
	defer clear(data)
	first, err := readControlFrame(conn, data)
	if err != nil {
		return err
	}
	bidirectional := false
	switch {
	case controlKind(first) == controlReady && offersContentType(first[4:]):
		if err := writeControlFrame(conn, controlAccept, true); err != nil {
			return err
		}
		start, err := readControlFrame(conn, data)
		if err != nil {
			return err
		}
		if controlKind(start) != controlStart || !startContentType(start[4:]) {
			return ErrInvalidFrame
		}
		bidirectional = true
	case controlKind(first) == controlStart && startContentType(first[4:]):
	default:
		return ErrInvalidFrame
	}
	for {
		size, err := readSize(conn)
		if err != nil {
			return ErrStreamEnded
		}
		if size == 0 {
			stop, err := readControlBody(conn, data)
			if err != nil {
				return err
			}
			if controlKind(stop) != controlStop {
				return ErrInvalidFrame
			}
			if bidirectional {
				// FINISH is a courtesy: a resolver that hangs up right after
				// STOP has still ended its stream cleanly.
				_ = writeControlFrame(conn, controlFinish, false)
			}
			return nil
		}
		if size > maxData {
			return ErrInvalidFrame
		}
		payload := data[:int(size)]
		if _, err := io.ReadFull(conn, payload); err != nil {
			clear(payload)
			return ErrStreamEnded
		}
		err = handle(payload)
		clear(payload)
		if err != nil {
			return err
		}
	}
}

// readControlFrame reads an escaped control frame: a zero length, then the
// control frame's own length and body.
func readControlFrame(conn io.Reader, buf []byte) ([]byte, error) {
	escape, err := readSize(conn)
	if err != nil {
		return nil, err
	}
	if escape != 0 {
		return nil, ErrInvalidFrame
	}
	return readControlBody(conn, buf)
}

func readControlBody(conn io.Reader, buf []byte) ([]byte, error) {
	size, err := readSize(conn)
	if err != nil {
		return nil, err
	}
	if size < 4 || size > maxControl {
		return nil, ErrInvalidFrame
	}
	body := buf[:int(size)]
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, ErrIncomplete
	}
	return body, nil
}

func controlKind(body []byte) uint32 { return binary.BigEndian.Uint32(body[:4]) }

// contentTypes lists the CONTENT_TYPE fields of a control frame's body, or
// reports a malformed field list.
func contentTypes(fields []byte) ([]string, bool) {
	var out []string
	for len(fields) > 0 {
		if len(fields) < 8 {
			return nil, false
		}
		kind, size := binary.BigEndian.Uint32(fields[:4]), binary.BigEndian.Uint32(fields[4:8])
		if uint64(size) > uint64(len(fields)-8) {
			return nil, false
		}
		if kind == contentTypeField {
			out = append(out, string(fields[8:8+size]))
		}
		fields = fields[8+size:]
	}
	return out, true
}

// offersContentType reports a READY that offers dnstap among its types.
func offersContentType(fields []byte) bool {
	types, ok := contentTypes(fields)
	for _, t := range types {
		if t == contentType {
			return ok
		}
	}
	return false
}

// startContentType admits a START naming dnstap, or naming nothing (the
// type was agreed in READY and ACCEPT).
func startContentType(fields []byte) bool {
	types, ok := contentTypes(fields)
	return ok && len(types) <= 1 && (len(types) == 0 || types[0] == contentType)
}

func writeControlFrame(conn io.Writer, kind uint32, withType bool) error {
	body := binary.BigEndian.AppendUint32(nil, kind)
	if withType {
		body = binary.BigEndian.AppendUint32(body, contentTypeField)
		body = binary.BigEndian.AppendUint32(body, uint32(len(contentType)))
		body = append(body, contentType...)
	}
	frame := binary.BigEndian.AppendUint32(nil, 0)
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(body)))
	_, err := conn.Write(append(frame, body...))
	return err
}
