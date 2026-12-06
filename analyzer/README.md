# analyzer/ — probectl BGP analyzer (Python)

The BGP analyzer is the one probectl component written in Python (the language has
the richest BGP/MRT libraries). It analyzes **public** collector data — **RouteViews**
and **RIPE RIS** **MRT** archives (MRT, RFC 6396, is the standard binary archive
format for BGP table snapshots and update streams) supplied as **bring-your-own
artifacts** (bulk-download and decompress them yourself: the analyzer fetches no
archives and does no decompression), plus the **RIS Live**
websocket, RIPE's real-time feed of BGP messages — does per-prefix AS-path
monitoring with origin-change / hijack / leak detection and **RPKI** (RFC 6811)
validation (checking each announcement against cryptographically published
statements of which AS may originate a prefix), and emits `probectl.bgp.events`
as JSON Lines (one JSON object per line — streamable, no enclosing array). The Go
side (`internal/bgp`) bridges those onto the bus as the canonical
`probectl.bgp.v1.BGPEvent` protobuf, tenant-keyed. Direct router BMP ingest lives
in Go (`probectl-bmp-listener`) because it is a served mTLS socket, not a public
collector fetch.

## Modules

| Module | Responsibility |
| ------ | -------------- |
| `mrt.py` | streaming RFC 6396 parser (TABLE_DUMP_V2 RIB + BGP4MP UPDATE) — yields routes one at a time |
| `rislive.py` | RIS Live JSON parsing (replayable core) + a reconnecting websocket client |
| `as_path.py` | complete AS sequence/set/confederation semantics and RFC 6793 four-octet reconstruction |
| `rpki.py` | RFC 6811 route-origin validation against a VRP set |
| `monitor.py` | per-prefix baseline + origin-change / possible-hijack / possible-leak detection |
| `events.py` | the `BGPEvent` schema (its JSON form is the contract with the Go bridge) |
| `config.py` | monitored prefixes, expected origins, no-transit ASNs, RPKI source, tenant (loaded from JSON) |
| `emit.py` | JSON-Lines event sink (a Kafka sink is a future addition) |
| `log.py` | `structlog` setup (JSON log lines on stderr — no `print`) |
| `pipeline.py` / `__main__.py` | wiring + CLI |

## Usage

```sh
# From analyzer/: every downloaded package is verified against a hash.
python -m pip install --require-hashes -r requirements-build.lock
python -m pip install --require-hashes -r requirements-dev.lock
python -m pip install --no-build-isolation --no-deps -e .
# Optional live RIS Live streaming also needs the runtime lock:
python -m pip install --require-hashes -r requirements.lock

# process a RouteViews / RIS MRT dump (bring-your-own artifact: download and
# decompress it first — the analyzer reads plain MRT bytes, no bz2/gzip)
bzip2 -dk rib.20260101.0000.bz2   # → rib.20260101.0000 (raw MRT)
python -m probectl_analyzer --config config.json --mrt rib.20260101.0000

# replay a recorded RIS Live capture (JSON Lines)
python -m probectl_analyzer --config config.json --replay ris-capture.jsonl

# stream live from RIS Live, writing JSONL to a file instead of stdout
python -m probectl_analyzer --config config.json --ris-live --out /var/lib/probectl/bgp-events.jsonl
```

Events are written as JSON Lines to stdout (or `--out FILE`). The Go side
(`internal/bgp`) is a **bridge package embedded in the control plane**, not a
standalone CLI: it reads this JSONL stream, validates each event's tenant, and
republishes onto the bus as the `probectl.bgp.v1.BGPEvent` protobuf. Wire the
analyzer's output to that reader (e.g. a file/pipe the control plane consumes).

For router-native BMP (BGP Monitoring Protocol), use `probectl-bmp-listener`
instead. It accepts mTLS sessions, derives the tenant from the peer certificate,
and publishes into the same `probectl.bgp.events` topic.

### Config (`config.json`)

```json
{
  "tenant_id": "acme",
  "collector": "rrc00",
  "rpki_vrp_file": "vrps.json",
  "monitored_prefixes": [
    {"prefix": "192.0.2.0/24", "expected_origins": [64496], "no_transit": [64666]}
  ]
}
```

`tenant_id` is required — every emitted event carries it, and the bridge rejects
any event without one (fail closed: an unattributable event is dropped, never
guessed). `event_suppression_seconds` (default `300`, `0` disables) emits one
event per (prefix, event type, observed origin) per window instead of one per
BGP update — a real anomaly is re-announced by every collector peer on every
update, thousands of times per five minutes (DPR-056); the run summary logs
how many repeats were suppressed. A timestamped observation cannot move a
prefix baseline backward; after a dated observation, undated records are also
discarded. A timestamp more than five minutes ahead of the analyzer clock is
discarded so a forged future record cannot pin the baseline. The analyzer logs
discard counts at powers of two to bound log volume. Observations with the
same timestamp retain arrival order and may disagree across peers.
`rpki_vrp_file` (or `rpki_vrp_url`) points at a `rpki-client` /
Routinator VRP JSON export (a **VRP**, Validated ROA Payload, is one
prefix→origin-AS authorization an RPKI validator has verified); omit it and
RPKI status degrades to `unknown` rather than blocking analysis. Either source
is streamed and filtered to the ROAs overlapping `monitored_prefixes` while it
loads (a full public export such as `https://rpki.cloudflare.com/rpki.json`,
~100 MB, stays at a few MB of memory; exports over 1 GiB are refused and
degrade to `unknown`; DPR-055). The load logs `loading RPKI VRP export` /
`RPKI VRP export loaded` with the scanned and kept counts.
URL redirects are refused before a second destination is contacted, so a
validator cannot steer the analyzer to a private address or plaintext URL.
The development-only `rpki_vrp_allow_insecure` setting must be a JSON boolean;
the string `"false"` is rejected rather than treated as true.

The source adapters retain complete AS segments, repeated ASNs and full
unsigned four-byte values. MRT reconstruction uses the record's declared ASN
width and records how optional `AS4_PATH` was handled, following
[RFC 6793 sections 4.2.3 and 6](https://www.rfc-editor.org/rfc/rfc6793.html#section-4.2.3).
An AS set, confederation-only path or unreconstructed `AS_TRANS` does not prove
a unique origin. Such an observation cannot replace the origin baseline or
produce an origin/RPKI verdict. The legacy flat event path is descriptive;
it is not an ordered forwarding proof or a complete public routing table.

RIS normalization admits the whole message against a default 64 MiB workspace,
including segment objects and each announced prefix's path copy. The per-tenant
`ris_message_memory_bytes` config key selects a different positive finite
workspace for live input and replay (the parser library accepts `memory_bytes`).
JSON input workspace is reserved before decoding and normalization uses the remainder. Accepted paths
are complete; a malformed or unadmitted message returns no routes. This replaces
the former independent 1,024-hop ceiling. Live websocket framing still applies
independently.
MRT and RIS observations include complete IPv4/IPv6 withdrawals before the
same message's announcements. Withdrawals carry no invented AS path or origin.
Malformed update tails produce no partial changes. RIS admission charges the
complete announcement and withdrawal cohorts rather than independent prefix
or announcement counts. The anomaly monitor still emits only detections;
these observations alone do not establish a complete or current public RIB.
The Go bridge separately admits JSON Lines up to 16 MiB, including both complete
old and new paths in an origin-change event. Larger records fail the stream;
they are never clipped or partially published, and tenant binding still applies.

## Conventions

- `structlog` for structured logging — no `print` in production code.
- Stream-process MRT dumps; never load full RIB tables into memory.
- Treat all fetched collector data as **untrusted**; fetch over TLS with
  certificate validation; a down/rate-limited source degrades gracefully and
  never breaks core function.
- Detections are **signals** (confidence + severity, tunable), never actions —
  probectl is not an IPS.
- RouteViews/RIS are open data; their AUP/provenance is tracked for MSP/commercial
  resale (not for private development or single-tenant OSS use) — see
  [`docs/opendata-aup.md`](../docs/opendata-aup.md).

These are project-wide rules, not analyzer quirks — the full list is
[CONTRIBUTING.md → Non-negotiables](../CONTRIBUTING.md#non-negotiables).

## Development

```sh
make lint-python          # ruff check + black --check        (from repo root)
make test-python          # pytest, with an 85% coverage floor (from repo root)
```

The tests run entirely offline against **recorded fixtures** — a fixture is a
checked-in, known-good input a test replays, here hand-built MRT byte streams
(`tests/mrt_fixtures.py`) and in-repo RIS Live message fixtures — so no test
ever reaches a live collector, and a collector outage can never redden CI. CI
installs both `requirements-build.lock` and `requirements-dev.lock` with
content hashes, then installs the local analyzer without a second build
environment or dependency resolution. CI fails if the pins drift.
