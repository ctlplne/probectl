// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package chclient is the shared ClickHouse HTTP-interface client used by every
// ClickHouse-backed store (flowstore, otelstore, pathstore, ebpfstore). Those
// stores had each hand-rolled the SAME transport: a circuit-breaker wrapper, a
// JSONEachRow row decoder, a param_* query-string builder, and the
// any→float/string/int coercions — four near-identical copies that drifted
// (only one had per-target breakers). CODE-006 extracts them here once:
//
//   - Conn: a hardened (TLS-validated) HTTP client with a circuit breaker PER
//     data-plane endpoint (SCALE-021 — one down silo never trips another), and
//     Do/Stats over it.
//   - Decode: the JSONEachRow → []map[string]any parse.
//   - Params: the server-bound param_* query-string (values never enter SQL).
//   - Float/String/Int/UintSlice/Count: the result coercions.
//
// Stores keep their own DDL, routing, and tenant-scoping logic and build their
// SQL; chclient owns only the wire transport + decode, so a fix (e.g. the
// per-target breaker) lands once for all four.
package chclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/breaker"
	"github.com/ctlplne/probectl/internal/crypto"
)

// GroupedInsert are the settings of a small write. ClickHouse puts the writes that
// arrive together into one part instead of minting one for each (SCALE-006), and it
// answers when the part is stored, so the retry and dead-letter contract still sees
// real failures. Each writer waits for its group. The server's own window of up to
// 200 ms would hold a consumer that writes message after message to a few messages a
// second, however fast the machine is; this one leaves room for about forty.
const GroupedInsert = "async_insert=1, wait_for_async_insert=1, async_insert_busy_timeout_ms=20"

// MaxResponseBytes bounds how many bytes a single ClickHouse HTTP response body
// is read into memory on the result-read path (RED-003a / SCALE-001). The
// ClickHouse endpoint is authenticated infrastructure, but a huge or malicious
// response (a runaway query, a compromised/spoofed data plane) must not be
// buffered without limit: an unbounded io.ReadAll on a multi-GiB body is an
// all-tenant memory DoS in the shared control plane. 64 MiB comfortably holds
// any legitimate JSONEachRow result the stores aggregate (top-talkers,
// capacity buckets, counts) while turning an oversized body into a bounded
// error instead of an allocation.
const MaxResponseBytes = 64 << 20 // 64 MiB

// ErrResponseTooLarge is returned by ReadResponseBody when the ClickHouse
// response exceeds MaxResponseBytes. It is a fail-closed signal: the caller
// errors the read rather than returning a truncated (and therefore wrong) decode.
var ErrResponseTooLarge = fmt.Errorf("chclient: clickhouse response exceeds %d-byte limit", MaxResponseBytes)

// ReadResponseBody reads a ClickHouse HTTP response body into memory under a
// hard MaxResponseBytes cap (RED-003a / SCALE-001). It reads at most
// MaxResponseBytes+1 via an io.LimitReader and treats hitting the +1 sentinel
// byte as an overflow — so an oversized/malicious body returns
// ErrResponseTooLarge after allocating ≤64 MiB, never the full body. Every
// store's live ClickHouse read funnels through this one helper (the CODE-006
// shared-transport seam), so the bound holds for flowstore, ebpfstore,
// pathstore, and otelstore on the path the consumer actually calls.
func ReadResponseBody(r io.Reader) ([]byte, error) {
	return ReadResponseBodyBounded(r, MaxResponseBytes)
}

type responseBudgetOverflow struct{ limit int64 }

func (e responseBudgetOverflow) Error() string {
	return fmt.Sprintf("chclient: clickhouse response exceeds %d-byte limit", e.limit)
}
func (e responseBudgetOverflow) Unwrap() error { return ErrResponseTooLarge }

// ReadResponseBodyBounded accepts a trusted operation-specific allocation
// budget. The default helper retains its existing limit for all other stores.
// Zero never disables admission; the sentinel must fit the host allocation type.
func ReadResponseBodyBounded(r io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 || limit >= int64(^uint(0)>>1) {
		return nil, fmt.Errorf("chclient: response byte budget must be positive and sentinel-safe")
	}
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("chclient: read clickhouse response: %w", err)
	}
	if int64(len(body)) > limit {
		if limit == MaxResponseBytes {
			return nil, ErrResponseTooLarge
		}
		return nil, responseBudgetOverflow{limit: limit}
	}
	return body, nil
}

// CopyRows streams a JSONEachRow response body into w and returns the rows it
// carried (one per newline). A tenant export can far exceed MaxResponseBytes,
// so it is copied through, never read into memory.
func CopyRows(w io.Writer, r io.Reader) (int64, error) {
	var rows int64
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			rows += int64(bytes.Count(buf[:n], []byte{'\n'}))
			if _, werr := w.Write(buf[:n]); werr != nil {
				return rows, werr
			}
		}
		if err == io.EOF {
			return rows, nil
		}
		if err != nil {
			return rows, err
		}
	}
}

// errServerError is the sentinel the breaker callback returns for an
// upstream-fault HTTP response (5xx / 429). It counts the response as a breaker
// failure (RESIL-005: an up-but-erroring store must short-circuit too) while the
// response still escapes to the caller, which keeps the body/status. Do strips
// this sentinel so callers see a successful transport with the real response.
var errServerError = errors.New("chclient: upstream server error (5xx/429)")

// serverFault reports whether an HTTP status is an upstream fault that should
// count against the circuit breaker: 5xx (server error) or 429 (overload).
func serverFault(status int) bool {
	return status >= 500 || status == http.StatusTooManyRequests
}

// Conn is a breaker-guarded ClickHouse HTTP connection. The zero value is not
// usable; call NewWithClient.
type Conn struct {
	def      *breaker.Breaker
	client   *http.Client
	breakers sync.Map // baseURL -> *breaker.Breaker (per-target, SCALE-021)
}

// NewWithClient builds a Conn over a caller-supplied HTTP client. Production
// wiring uses it for certificate-verifying, origin-bound datastore credentials;
// tests also use it to inspect requests without a socket. A nil client falls
// back to the hardened one, so the injection seam can never silently downgrade
// production TLS.
func NewWithClient(client *http.Client) *Conn {
	if client == nil {
		client = crypto.HardenedHTTPClient(30 * time.Second)
	}
	return &Conn{def: breaker.New(0, 0), client: client}
}

// BreakerFor returns the circuit breaker for a routed endpoint: the pooled
// default ("") uses the long-lived breaker; each siloed BaseURL gets its own so
// one silo's outage can't trip another's writes (SCALE-021).
func (c *Conn) BreakerFor(base string) *breaker.Breaker {
	if base == "" {
		return c.def
	}
	key := strings.TrimRight(base, "/")
	if b, ok := c.breakers.Load(key); ok {
		return b.(*breaker.Breaker)
	}
	b, _ := c.breakers.LoadOrStore(key, breaker.New(0, 0))
	return b.(*breaker.Breaker)
}

// Do issues req through the circuit breaker for the given data-plane endpoint
// (base "" = the pooled default). The response escapes to the caller, which
// must close it.
func (c *Conn) Do(base string, req *http.Request) (*http.Response, error) {
	return c.do(base, req, false)
}

// DoBudgetedQuery serves a trusted, read-only registry query with explicit
// execution/read/memory/group limits. A recognized HTTP 500 cost refusal proves
// a responding server; it must not trip a shared breaker for sibling tenants.
// The refusal response still reaches the caller unchanged. Transport failures,
// HTTP 429/503, ClickHouse 202 overload, unknown errors and ordinary Do retain
// their existing RESIL-005 breaker behavior.
func (c *Conn) DoBudgetedQuery(base string, req *http.Request) (*http.Response, error) {
	return c.do(base, req, true)
}

func queryBudgetRefusal(response *http.Response) bool {
	if response.StatusCode != http.StatusInternalServerError {
		return false
	}
	codes := response.Header.Values("X-ClickHouse-Exception-Code")
	if len(codes) != 1 {
		return false
	}
	switch codes[0] {
	case "158", "159", "160", "191", "241", "307", "396":
		return true
	default:
		return false
	}
}

func (c *Conn) do(base string, req *http.Request, budgetedQuery bool) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("chclient: request URL is required")
	}
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	var resp *http.Response
	err := c.BreakerFor(base).DoWithOutcome(func() (breaker.Outcome, error) {
		r, e := c.client.Do(req) //nolint:bodyclose // escapes to the caller
		if e != nil {
			if callerErr := req.Context().Err(); callerErr != nil && errors.Is(e, callerErr) {
				return breaker.OutcomeNeutral, e
			}
			return breaker.OutcomeFailure, e
		}
		resp = r
		// RESIL-005: a completed-but-5xx/429 response is an upstream fault.
		// Count it against the breaker (return the sentinel) but still surface
		// the response — Do strips the sentinel below so the caller can read
		// the body/status.
		if serverFault(r.StatusCode) {
			if budgetedQuery && req.Method == http.MethodPost && queryBudgetRefusal(r) {
				return breaker.OutcomeSuccess, nil
			}
			return breaker.OutcomeFailure, errServerError
		}
		return breaker.OutcomeSuccess, nil
	})
	if errors.Is(err, errServerError) {
		err = nil
	}
	return resp, err
}

// Stats covers every endpoint this connection has used, the pooled one and each
// routed data plane: the counters add up, and one open breaker makes the whole
// open, so an outage of a tenant's own ClickHouse shows on the same metric. A
// routed endpoint counts only while open: half-open lasts until its next call,
// which an idle plane may never make.
func (c *Conn) Stats() breaker.Stats {
	total := c.def.Stats()
	c.breakers.Range(func(_, b any) bool {
		one := b.(*breaker.Breaker).Stats()
		if one.State == breaker.StateOpen {
			total.State = breaker.StateOpen
		}
		total.Trips += one.Trips
		total.ShortCircuits += one.ShortCircuits
		return true
	})
	return total
}

// Ping reports whether the ClickHouse HTTP endpoint at base is reachable
// (PLAT-09): it issues the cheapest query through the same breaker-guarded,
// TLS-validated transport the stores use, so /v1/diagnostics can surface a
// ClickHouse outage instead of silently reporting the event stores healthy.
// A transport error or a non-2xx status is unreachable/unhealthy; connection
// details stay inside the error the caller chooses to redact.
func (c *Conn) Ping(ctx context.Context, base string) error {
	u := strings.TrimRight(base, "/") + "/?query=" + url.QueryEscape("SELECT 1")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(base, req)
	if err != nil {
		return fmt.Errorf("chclient: clickhouse ping: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("chclient: clickhouse ping status %d", resp.StatusCode)
	}
	return nil
}

// Params carries SERVER-BOUND query parameters: each key k is sent as param_k
// and bound by ClickHouse to the {k:Type} placeholder, so a value is data, not
// SQL syntax — no client-side escaping, no injection surface.
type Params map[string]string
