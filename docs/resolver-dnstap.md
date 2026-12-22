# Resolver dnstap coverage and pressure

> - **Kind:** How-to
> - **What it is:** The procedure for sending reduced counts from a closed dnstap file, or the live dnstap stream, of your own [DNS](glossary.md#dns) (Domain Name System) resolver to probectl over the existing evidence connection, and for reading the coverage and pressure results.
> - **Why it exists:** A resolver can see failures that probes cannot. The raw dnstap file holds query names and client addresses, so probectl never receives it: the `probectl dnstap submit` command reduces it on the resolver host and sends only per-minute counts.
> - **Use it when:** You run a BIND (Berkeley Internet Name Domain, a common DNS server) resolver, you want to know how many client responses it returned, how many were NXDOMAIN (name does not exist), SERVFAIL (the resolver failed to answer) or truncated, and you want probectl to raise a signal when a resolver shows sustained errors.
> - **Read before:** [Configuration](configuration.md), for the control-plane keys that tune the detector, and the [Glossary](glossary.md), for terms such as [tenant](glossary.md#tenant) and [sensor](glossary.md#sensor) (the code calls a sensor an agent), and [Enrollment](agent/enrollment.md), for how an agent receives its certificate.
> - **Read after:** [Features](features.md), to see where resolver coverage sits among the other capabilities.

## What this page covers

dnstap is a format that a DNS resolver uses to log the messages it handles.
A resolver writes dnstap frames into a file, and the file is framed with
Protobuf (Google's binary message format) frames inside Frame Streams (a length-prefixed stream format with start and stop control
frames). This page covers two paths. You can close a dnstap file on the
resolver host and run a command that counts responses per minute and sends
the counts to the [control plane](glossary.md#control-plane). Or the resolver
can write its dnstap stream live to a local socket, where `probectl dnstap
listen` counts each minute as it ends and sends it (see
[Live stream](#live-stream)). With `--lookups`, the listener also sends each
client lookup, reduced on the resolver host, to the DGA and exfiltration
detectors (see [Lookups for the DNS detectors](#lookups-for-the-dns-detectors)).

Either way the dnstap itself stays on the resolver host. `probectl dnstap
listen` opens a local Unix socket for the resolver and nothing else; the only
network connection either command opens is the one to the control plane, so
the ingest surface is that connection, described next.

## How it works

1. **Reduce on the host.** The command refuses anything that is not a regular
   file, refuses a file larger than 128 MiB, and refuses a file that changes
   size or modification time while it reads
   ([`dnstap.go:76-103`](../internal/cli/dnstap.go)). The reader checks the
   Frame Streams start frame, the content type `protobuf:dnstap.Dnstap` and
   the stop frame ([`frame_reader.go:64-119`](../internal/threat/dnstap/frame_reader.go)).
   A frame over 128 KiB, a control frame over 512 bytes, a file with no stop
   frame, or bytes after the stop frame returns an error and produces no
   counts ([`frame_reader.go:15-22`](../internal/threat/dnstap/frame_reader.go),
   [`frame_reader.go:82-84`](../internal/threat/dnstap/frame_reader.go) for
   trailing bytes; test `TestResolverCaptureDistinguishesIncompleteAndInvalidFraming`
   covers a missing stop frame and an oversize first frame).
2. **Count only client responses.** For each frame of kind
   `CLIENT_RESPONSE`, the reader keeps the response time, the DNS response
   code and the truncation flag. It adds one to the minute that holds the
   response time ([`closed_file.go:105-116`](../internal/threat/dnstap/closed_file.go)).
   The file may hold at most 1,048,576 frames and the window at most 120
   minutes ([`closed_file.go:20-25`](../internal/threat/dnstap/closed_file.go)).
3. **Send over mutual [TLS](glossary.md#tls) (Transport Layer Security), [mTLS](glossary.md#mtls) for short.** The command dials the evidence address
   with the evidence certificate and key, and checks the server
   against the [CA](glossary.md#ca) (certificate authority) file you give it.
   The certificate must carry an entity-plane [SPIFFE](glossary.md#spiffe) identity (Secure
   Production Identity Framework for Everyone): the command reads it first
   and stops if it is absent
   ([`entity_client.go:49-77`](../internal/agent/entity_client.go),
   `crypto.EntitySPIFFEIDFromCertFile` in [`spiffe.go:211`](../internal/crypto/spiffe.go)).
   The client floor is TLS 1.3 ([`identity_test.go:85-88`](../internal/crypto/identity_test.go)).
   The agent listener is built with `crypto.ServerMTLSConfigRevocable`
   ([`server.go:131`](../internal/agenttransport/server.go)), which reaches
   `serverMTLSConfig`: TLS 1.3 floor, a verified client certificate required,
   and session tickets off ([`mtls.go:111-128`](../internal/crypto/mtls.go),
   [`tls.go:59-61`](../internal/crypto/tls.go),
   [`tls.go:76-83`](../internal/crypto/tls.go)). If the certificate,
   key or CA cannot load, the command stops with
   `verified resolver evidence identity is unavailable` and sends nothing
   ([`dnstap.go:106-109`](../internal/cli/dnstap.go)).
4. **Bind the tenant from the certificate.** The request carries no tenant
   or agent field. The control plane reads the [tenant](glossary.md#tenant)
   and agent from the certificate, checks that the serial was issued to that
   agent and that the agent is not revoked, and rejects the request
   otherwise ([`entity_evidence.go:255-284`](../internal/agenttransport/entity_evidence.go)).
   It then requires that the certificate names the same source reference you
   sent, and that tenant, agent and serial match
   ([`resolver_dns.go:81-92`](../internal/agenttransport/resolver_dns.go)).
5. **Treat the counts as untrusted.** The server rebuilds the capture from
   the message, refuses unknown protobuf fields, any interval outside the
   last 24 hours or not on a minute boundary, and any message over 16 KiB
   once encoded ([`resolver_dns.go:39-70`](../internal/agenttransport/resolver_dns.go),
   [`closed_file.go:122-140`](../internal/threat/dnstap/closed_file.go)). A
   per-tenant limit then applies, and the store refuses new minutes once a
   tenant holds 100,000 stored minutes
   ([`resolver_dns.go:93-95`](../internal/agenttransport/resolver_dns.go),
   [`resolver_dns_capture.go:121-152`](../internal/store/resolver_dns_capture.go)).
6. **Store under the tenant, only for an assigned source.** The write runs
   inside the tenant's scope, and succeeds only when an active source
   assignment links that agent and source reference to a device in the same
   [routing context](glossary.md#routing-context) ([`resolver_dns_capture.go:88-120`](../internal/store/resolver_dns_capture.go)).
   With no assignment, the control plane answers `FailedPrecondition`
   ([`resolver_dns.go:133-134`](../internal/agenttransport/resolver_dns.go)).

### What probectl keeps about names and addresses

Unless you opt in with `--lookups` (see
[Lookups for the DNS detectors](#lookups-for-the-dns-detectors)), no query
name and no client address is stored or sent. The file can hold
both. The reader parses each response into a short-lived in-memory DNS
message ([`observation.go:184-187`](../internal/threat/dnstap/observation.go)),
and only the response code, the truncation flag and the query type survive
into the observation it returns
([`observation.go:188-194`](../internal/threat/dnstap/observation.go)); the
question and client address it also returns are read only by the lookup path. The
raw frame bytes are cleared after each frame
([`frame_reader.go:93-97`](../internal/threat/dnstap/frame_reader.go)); this
page does not claim that the memory of the parsed message is wiped. The code
applies no hashing or truncation, because it never keeps the values. What
leaves the host is the per-minute counts: client responses, NXDOMAIN,
SERVFAIL and truncated ([`closed_file.go:35-42`](../internal/threat/dnstap/closed_file.go)).
The stored row adds the tenant, context, device, agent, source reference,
the two assignment times, the capture digest and the detector policy
([`resolver_dns_capture.go:175-183`](../internal/store/resolver_dns_capture.go)).
The query type is not stored. With `--lookups`, the control plane also keeps,
per tenant and day, how often each registered domain was looked up, for test
discovery; it keeps no client address
([Lookups for the DNS detectors](#lookups-for-the-dns-detectors)). Keep the dnstap file in a restricted directory on the resolver host, because the
command does not delete or protect it.

## Steps

1. **Enroll the agent and assign the source.** In the right tenant and
   routing context, create a canonical device for the resolver and enroll an
   agent that holds an entity-plane evidence certificate (see
   [Enrollment](agent/enrollment.md)). Run
   `probectl entities sources-assign`, with a body that holds `agent_id`,
   `source_kind` set to `dns_resolver`, your `source_ref`, `context_id` and
   `anchor_entity_id` set to the device UUID
   ([`surfaces.go:252-253`](../internal/cli/surfaces.go)). The source
   reference is 1 to 128 characters of letters, digits, `.`, `-` and `_`,
   and cannot start with a punctuation mark
   ([`closed_file.go:143-155`](../internal/threat/dnstap/closed_file.go)).
   Use the same reference in step 3.
2. **Capture a file.** Configure your resolver to write client-response
   frames to a local file. BIND supports `dnstap { client response; };` and
   `dnstap-output file "<local path>";`. Close or roll the file gracefully so
   it ends with a stop frame. Start the capture after the certificate and the
   source assignment are active.
3. **Submit.** Run `probectl dnstap submit` with the file, the source
   reference, the UTC minute bounds and the evidence address, certificate,
   key and CA. The bounds are RFC 3339 times (a date-time format such as
   `2026-12-05T10:00:00Z`) on whole minutes, `--from` inclusive and `--to`
   exclusive, at most 120 minutes apart
   ([`closed_file.go:54-59`](../internal/threat/dnstap/closed_file.go)).
   Every minute must be finished and must end within the last 24 hours
   ([`closed_file.go:130`](../internal/threat/dnstap/closed_file.go),
   [`pressure.go:87-89`](../internal/threat/dnstap/pressure.go)). Choose the
   whole minutes inside the file: responses in the one minute on either side
   are counted as `clipped_responses` and left out, and a response further
   outside returns an error ([`closed_file.go:92-98`](../internal/threat/dnstap/closed_file.go)).
4. **Read the receipt.** The command prints JSON with `intervals`,
   `pressure_signals`, `evidence_sha256`, `coverage` and
   `clipped_responses` ([`dnstap.go:66-73, 114-118`](../internal/cli/dnstap.go)).
5. **Read coverage.** Run `probectl entities resolver-dns-coverage <device UUID>`
   with the query parameters `context_id`, `agent_id` and `source_ref`. The
   default is 10 completed minutes. `minutes` accepts 1 to 120
   ([`resolver_dns_coverage.go:29-36`](../internal/control/resolver_dns_coverage.go)).
   The caller needs both the entity-read and the metrics-read permission
   ([`resolver_dns_coverage.go:49-53`](../internal/control/resolver_dns_coverage.go)).
   Each row holds the minute (`from` and `to`) and the four counts above. A minute you did not submit is absent.
   The status is `closed_file_intervals_present`,
   `missing_closed_file_intervals` or `no_recent_capture`
   ([`resolver_dns_capture.go:272-278`](../internal/store/resolver_dns_capture.go)).
6. **Read pressure signals in Incidents.** See [Pressure signals](#pressure-signals).

### What the command prints

These are real outputs of the command at this commit. `--help` lists every
option:

```text
$ probectl dnstap submit --help
Usage of probectl dnstap submit:
  -capture-file string
    	closed local dnstap file
  -evidence-addr string
    	agent evidence mTLS address
  -evidence-ca string
    	control-plane CA path
  -evidence-cert string
    	enrolled evidence certificate path
  -evidence-key string
    	enrolled evidence key path
  -evidence-server-name string
    	optional certificate server name
  -from string
    	inclusive RFC3339 minute start
  -source string
    	exact operator-configured resolver source reference
  -to string
    	exclusive RFC3339 minute end
```

With a required option missing, the command exits with status 2 before it
reads any file or opens any connection:

```text
$ probectl dnstap submit
dnstap submit: closed file, exact source, interval and mTLS identity are required
```

## A running example

The file below is a one-response dnstap file built for this page: one
`CLIENT_RESPONSE` for `example.test` with response code NXDOMAIN, inside a
two-minute window. The window times are real values from the day this page
was checked, so they will not fit your clock. The file and certificate paths are shortened from the paths used in the run.

```text
$ probectl dnstap submit \
    --capture-file /var/lib/dnstap/resolver.dnstap \
    --source resolver-a \
    --from 2026-12-05T16:52:00Z --to 2026-12-05T16:54:00Z \
    --evidence-addr 127.0.0.1:1 \
    --evidence-cert /etc/probectl/evidence.pem \
    --evidence-key /etc/probectl/evidence.key \
    --evidence-ca /etc/probectl/ca.pem
dnstap submit: verified resolver evidence identity is unavailable
```

What you see here comes from a run where no control plane listens and the
three certificate files are empty placeholders. The file passed reduction and
the 24-hour check, because the command reached the dial step. It then stopped
at the identity check and sent nothing. A successful submission prints the
receipt JSON described in step 4. This page does not record a submission
against a live control plane, so no success output is shown.

## Submitting more than one file

Submit new files oldest first for each assigned source. After the control
plane stores a minute, a later submission that overlaps stored minutes must
be an exact repeat. The control plane compares a digest of the reduced
message (counts, frame totals and source reference) and the minute range with
what it stored, so the same file with different bounds is a different upload
([`resolver_dns_capture.go:185-197`](../internal/store/resolver_dns_capture.go),
[`resolver_dns.go:60-64`](../internal/agenttransport/resolver_dns.go)). A different
upload for a stored minute returns `AlreadyExists`
([`resolver_dns_capture.go:185-197`](../internal/store/resolver_dns_capture.go),
[`resolver_dns.go:135-136`](../internal/agenttransport/resolver_dns.go)).
Minutes you skip stay absent in the coverage view. The control plane keeps
minutes for 24 hours and one minute, and drops older rows at the next
submission for that tenant
([`resolver_dns_capture.go:130-131`](../internal/store/resolver_dns_capture.go)).

## Pressure signals

The control plane raises a signal when the same error class (NXDOMAIN or
SERVFAIL) crosses all three floors in two adjacent minutes: a minimum number
of responses, a minimum number of errors, and a minimum share of errors
([`pressure.go:64-84`](../internal/threat/dnstap/pressure.go)). The signal has
warning severity and a fixed confidence attribute of 60
([`resolver_dns.go:203-211`](../internal/agenttransport/resolver_dns.go)). A
run of minutes that keeps the same class above the floors raises one signal,
not one per minute ([`resolver_dns.go:163-176`](../internal/agenttransport/resolver_dns.go)).

The detector is part of [NDR](glossary.md#ndr) (network detection and response; see [Configuration](configuration.md#ndr-lite-detection)). It runs only when `PROBECTL_NDR_ENABLED` and
`PROBECTL_DNSTAP_PRESSURE_ENABLED` are both on
([`builders.go:1075-1079`](../cmd/probectl-control/builders.go)). The three
floors are `PROBECTL_DNSTAP_MIN_RESPONSES`, `PROBECTL_DNSTAP_MIN_ERRORS` and
`PROBECTL_DNSTAP_ERROR_SHARE_BP`. Their defaults and ranges live in
[Configuration](configuration.md#ndr-lite-detection). The signal is
an observation of captured responses, and it does not block anything. Read the
linked resolver, its coverage and the ordinary service behavior in the same
[incident](glossary.md#incident) before you act.

## Live stream

A resolver can write dnstap to a socket as it answers, instead of to a file.
`probectl dnstap listen` serves that socket on the resolver host, counts each
minute the same way a closed file is counted, and sends every completed minute
over the same evidence connection, so pressure is evaluated within about a
minute of it happening
([`dnstap_listen.go`](../internal/cli/dnstap_listen.go)).

1. **Assign the source** as in step 1 of [Steps](#steps).
2. **Start the listener** before the resolver, as the user that owns the
   socket directory:

   ```sh
   probectl dnstap listen --socket /run/probectl/dnstap.sock \
     --source regional-resolver --evidence-addr control.example:9443 \
     --evidence-cert evidence.crt --evidence-key evidence.key \
     --evidence-ca ca.crt
   ```

   The socket is created with mode `0660`, so put the resolver's user in the
   socket's group. A leftover socket file is replaced only when nothing answers
   on it; any other file at the path is refused. Add `--print` to print each
   completed minute as a JSON line and send nothing, to check a resolver's
   stream before you enroll it.
3. **Point the resolver at the socket.** Unbound:

   ```text
   dnstap:
     dnstap-enable: yes
     dnstap-socket-path: "/run/probectl/dnstap.sock"
     dnstap-send-identity: no
     dnstap-send-version: no
     dnstap-log-client-response-messages: yes
   ```

   BIND: `dnstap { client response; };` and
   `dnstap-output unix "/run/probectl/dnstap.sock";` in `options`.

How the live counts work
([`live.go`](../internal/threat/dnstap/live.go),
[`stream.go`](../internal/threat/dnstap/stream.go)):

- **Handshake.** A resolver writing to a socket opens with READY and waits for
  ACCEPT, and after STOP waits for FINISH; the listener answers both. A stream
  that opens with START is read one way. Any other content type, a malformed
  frame or a frame over 128 KiB ends that connection; the resolver reconnects.
- **Minutes.** A client response counts in the minute of its own response
  time. A minute is published once it has ended and a grace for frames in
  flight has passed (`--grace`, 5 seconds by default), if anything observed it:
  a frame, or a resolver connected during it, so a quiet connected minute is
  published as zero. A minute nothing observed breaks the run, and pressure
  needs two consecutive minutes, so it starts over after a gap.
- **Late frames.** A response for a minute already published, or with a clock
  more than an hour from the listener's, counts as `outside_responses`, never
  in a minute.
- **Floods.** One interval holds at most 1,048,576 responses. A busier minute
  is published at that ceiling with every count scaled by the same factor, so
  each count stays a lower bound and the NXDOMAIN and SERVFAIL shares are what
  was observed; a flood is measured, not refused.
- **Delivery.** Completed minutes go oldest first, each batch unchanged until
  it is accepted, so a retry is an exact replay the control plane recognizes.
  While the control plane is unreachable, the listener keeps up to 120 batches
  and retries with a growing backoff (up to a minute). A batch refused for good
  (invalid, or minutes the control plane already holds different counts for,
  as after a restart inside a minute) is dropped and logged.

The control plane stores each minute and pairs it with the stored minute
before it, so a pressure signal can come from two separate submissions.
Lab check, 2026-12-20: Unbound 1.17.1 streamed live to `probectl dnstap listen
--print`; a minute of 200 ordinary and 100 random-subdomain queries read 300
responses with 100 name errors, and each flood minute of 100 ordinary and 400
random-subdomain queries read 500 with 400 name errors.

## Lookups for the DNS detectors

By default the listener sends counts only. With `--lookups` it also sends each
client lookup to the [NDR](glossary.md#ndr) DNS detectors: DGA (a client
resolving many generated-looking names, as malware does to find its command
server) and exfiltration (many unique subdomains under one domain: data
smuggled out in the names). These are the detectors the [eBPF](glossary.md#ebpf) layer-7 DNS input
feeds ([NDR](ndr.md#the-detectors)), so a resolver can point at an infected
client without any agent on it.

For each client response, only this leaves the resolver host
([`lookups.go`](../internal/threat/dnstap/lookups.go), decision D-65):

- the client's address, which the resolver records in the dnstap frame;
- the registered domain of the question, nothing left of it
  (`xq13k7vz0my5wt3hjb3fp8c.rendezvous.example` becomes `rendezvous.example`),
  the strictest D-65 form, used for every deployment;
- features computed from the raw name on the resolver host: the first label's
  entropy and length, the name's length, and two 8-byte keyed tokens, one for
  the whole name and one for the part left of the registered domain
  ([`dnsfeatures.go`](../internal/l7redact/dnsfeatures.go)). The key is random
  for each listener process and never leaves it, so the detectors can count
  distinct names and subdomains without learning them.

The raw name is never sent. The control plane refuses a minute that holds a
name other than a registered domain, or that breaks a bound
([`resolver_dns_lookups.go`](../internal/agenttransport/resolver_dns_lookups.go)).
It feeds the lookups to the resolver tenant's detectors in memory and stores
no lookup. After the detectors judge a minute, the control plane adds one
count per registered domain to the tenant's daily totals, so
[test discovery](ai-authoring.md#resolver-names) can propose a DNS test for a
busy name nobody tests. The totals hold the domain, its lookups and when it
was last seen, never a client address, and are kept
`PROBECTL_DNSTAP_NAME_DAYS` days (7 by default; `0` keeps none). A detection is a signal on an [incident](glossary.md#incident) in
that tenant: its target is the client's address, and its summary and
attributes hold the registered domain, the counts and
`dns.resolver.source_ref`, the resolver it came through. Like every NDR
detection it is a signal and never blocks anything.

1. **Turn it on.** Add `--lookups` to the `probectl dnstap listen` command in
   [Live stream](#live-stream). The control plane must run NDR
   (`PROBECTL_NDR_ENABLED`); otherwise it refuses each lookup minute with
   `Unimplemented`, the listener drops it and logs it, and the counts are not
   affected.
2. **Read the receipts.** Each lookup minute prints a JSON line with `from`,
   `lookups`, `dropped_lookups` and `dns_signals`, never a name or an address.
   With `--print` the line has no `dns_signals` and nothing is sent.
3. **Read detections** in Incidents and `GET /v1/threat/detections`
   ([NDR](ndr.md)).

Bounds: each minute carries at most 64 lookups per client and 8,192 in all;
the rest are counted in `dropped_lookups`. One client's share is enough for
both detectors, because 20 distinct names judge a DGA window and 30 queries an
exfiltration window ([`ndr-default.yaml`](../internal/threat/rules/ndr-default.yaml)).
A lookup for a minute already published, or with a clock more than an hour
from the listener's, is left out (its frame still counts). Lookup minutes are
delivered like counts: oldest first, unchanged until accepted. The control
plane answers a retried minute from its first receipt (it keeps the last
4,096), so a retry is not counted twice; after a control-plane restart the
detectors' windows start empty, as for every NDR input.

Lab check, 2026-12-21: stock BIND 9.20.31 streamed live to `probectl dnstap
listen --lookups --print`. An infected client's 22 generated names and 36
tunnel queries and an ordinary client's 40 lookups read 98 responses with 58
name errors, and 98 lookups with none dropped. The same traffic, captured to a
file, is a recorded fixture: the listener's reader turns it into exactly those
lookups with no raw label left
([`TestStockBINDCaptureReducesToLookups`](../internal/threat/dnstap/bind_lookups_test.go)).
Over real mTLS to real [PostgreSQL](glossary.md#postgres), the reduced minute raises one DGA and one
exfiltration detection on the incident of the resolver's tenant, the sibling
tenant's ordinary minute raises none, a retried minute is not counted twice,
and a raw name or a resolver the sender is not assigned is refused
([`TestResolverLookupsRaiseDNSDetectionsOverMTLS`](../internal/control/resolver_dns_lookups_integration_test.go)).

## Limits and failure modes

The status names in the table are [gRPC](glossary.md#grpc) status codes: the error names the control plane returns to the command.

| Situation | Result | Evidence |
| --- | --- | --- |
| Option missing or source reference invalid | Exit 2, nothing read or sent | [`dnstap.go:54-58`](../internal/cli/dnstap.go) |
| File over 128 MiB, over 1,048,576 frames, or not a regular file | Error, no counts | [`dnstap.go:81-83`](../internal/cli/dnstap.go), [`closed_file.go:85-87`](../internal/threat/dnstap/closed_file.go) |
| File ends with no stop frame | Error, no counts | test `TestReduceClosedCaptureKeepsBucketsAndRefusesPartialFiles` |
| Bytes after the stop frame | Error, no counts | [`frame_reader.go:82-84`](../internal/threat/dnstap/frame_reader.go) |
| File changes while it is read | `capture changed during the read` | [`dnstap.go:100-102`](../internal/cli/dnstap.go) |
| Window is not whole minutes, is over 120 minutes, or ends in the future or over 24 hours ago | Error | [`closed_file.go:54-59`](../internal/threat/dnstap/closed_file.go), [`closed_file.go:130`](../internal/threat/dnstap/closed_file.go) |
| Certificate, key or CA missing or unreadable | `verified resolver evidence identity is unavailable` | [`dnstap.go:106-109`](../internal/cli/dnstap.go) |
| Certificate not issued to the agent, or revoked | `Unauthenticated` or `PermissionDenied` | [`entity_evidence.go:273-282`](../internal/agenttransport/entity_evidence.go) |
| Peer is not a verified TLS peer, or the source reference is not the certificate's | `Unauthenticated` | [`resolver_dns.go:81-92`](../internal/agenttransport/resolver_dns.go) |
| Tenant over its evidence rate, or 100,000 stored minutes reached | `ResourceExhausted` | [`resolver_dns.go:93-95`](../internal/agenttransport/resolver_dns.go), [`resolver_dns.go:139-140`](../internal/agenttransport/resolver_dns.go) |
| No active source assignment | `FailedPrecondition` | [`resolver_dns.go:133-134`](../internal/agenttransport/resolver_dns.go) |
| Changed upload for a stored minute | `AlreadyExists` | [`resolver_dns.go:135-136`](../internal/agenttransport/resolver_dns.go) |
| Lookup minute with a name other than a registered domain, a token that is not 8 bytes, a clock outside its minute, over 64 lookups for one client, or over 3 MiB | `InvalidArgument`, nothing judged | [`resolver_dns_lookups.go`](../internal/agenttransport/resolver_dns_lookups.go) |
| Lookup minute while the control plane runs no NDR | `Unimplemented`; the listener drops it | [`resolver_dns_lookups.go`](../internal/agenttransport/resolver_dns_lookups.go) |

## What a count means

The stop frame proves that the file was closed. A dnstap file carries no
counter of frames the resolver dropped before it wrote them, so a minute with
zero responses describes that closed file only. It cannot show that the
resolver handled no DNS traffic.

[ISC BIND dnstap documentation](https://kb.isc.org/docs/aa-01342) ·
[BIND file rotation](https://bind9.readthedocs.io/en/stable/manpages.html#dnstap-reopen-roll-number) ·
[Configuration](configuration.md)
