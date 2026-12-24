# Voice / RTP tests

> - **Kind:** Concept
> - **What it is:** Two test types for phone systems. The `sip` test asks a phone server whether it is alive. The `voice` test sends a simulated phone call of Real-time Transport Protocol ([RTP](glossary.md#rtp)) packets to another of your [sensors](glossary.md#sensor), or to any target that echoes them, then scores the path with a mean opinion score ([MOS](glossary.md#mos)), a [jitter](glossary.md#jitter) figure and a loss figure.
> - **Why it exists:** A ping tells you a path is up. It does not tell you whether a call over that path would sound good. The voice test sends packets shaped like a real call and scores what comes back, so you can see call quality before a user complains.
> - **Use it when:** You need to measure call quality between two offices, or between a sensor and a phone system, a media gateway or any echo service on User Datagram Protocol ([UDP](glossary.md#tcp-and-udp)). Also use it to learn what the scores mean and what they do not mean.
> - **Read before:** [Active testing](features/active-testing.md) — how tests are created, scheduled and run.
> - **Read after:** [Deploying agents](deploying-agents.md) — where to place the sensor that runs the test.

## Check that a phone server answers

Before a call can sound good, a phone server has to take it. The `sip` test asks the server,
as phone systems ask each other: it sends an `OPTIONS` request of the Session
Initiation Protocol ([SIP](glossary.md#sip)), waits for the answer and measures how long that
took. No call is placed, no phone rings and nothing is registered, so the test needs no
account on the server ([`sip.go`](../internal/canary/sip.go)).

In the console, choose **Targets & Tests → New test**, the type **Phone server (SIP)**, and
give the server's name. From the command line:

```sh
probectl test create --name "phone server" --type sip --target pbx.example.com
```

| Parameter | Default | Valid values | Meaning |
| --- | --- | --- | --- |
| `target` | none, required | a host, or `host:port` | The server. Without a port it is 5060, or 5061 over [TLS](glossary.md#tls). |
| `transport` | `udp` | `udp`, `tcp`, `tls` | How the server is reached. TLS checks its certificate, like every TLS connection here. |
| `count` | `3` | 1 to 100 | How often one run asks over UDP, where a packet can get lost. Over TCP and TLS a run asks once. |
| `dscp` | `0` | 0 to 63 | The priority marking. |
| `ca_file` | none | a file on the sensor | Your own certificate authority, as for [web tests](configuration.md#http-server-tests). |

**Any answer below 500 says that the server works.** Many servers answer a stranger with
`401 Unauthorized` or `403 Forbidden`. They are alive, and the result shows the words. An
answer from 500 up, such as `503 Service Unavailable`, or no answer at all, fails the test.
Asterisk 20 answers `401` and Kamailio 5.7 answers `403` with the settings they are installed
with.

The result carries `probectl.sip.status_code`, `probectl.sip.reason`, `probectl.sip.server`
(what the server calls itself) and `probectl.sip.transport`, the round-trip and loss metrics
of a [network test](features/active-testing.md#network-tests-and-agent-to-agent), and
`sip.connect.ms` and `sip.tls.ms` over a connection. The certificate of a server reached
over TLS joins the [certificate inventory](tls-observability.md).

## The idea

Voice over [IP](glossary.md#ip) (Internet Protocol, abbreviated VoIP) sends speech as a stream of small UDP packets, one every 20 milliseconds. The packets
use a format called Real-time Transport Protocol ([RTP](glossary.md#rtp)). A
call sounds bad when those packets arrive late, arrive unevenly or do not arrive.

The `voice` test is a stunt double for a call. Nobody talks. The
[sensor](glossary.md#sensor) sends RTP packets of the same size and at the same
rate as a real call, marks them with the same priority tag, and sends them to a
target that sends every packet back: another of your sensors, which does that by
itself, or an echo service. From the returning packets it computes three numbers:

- **MOS** (mean opinion score). The [MOS](glossary.md#mos) is a call-quality
  score. The test computes it with a simplified version of the E-model in
  International Telecommunication Union Telecommunication Standardization
  Sector (ITU-T) recommendation G.107. The E-model is a published formula that
  predicts how listeners would rate a call from measurable impairments. The
  test reports values from 1.0 to 4.5.
- **Jitter.** [Jitter](glossary.md#jitter) is how unevenly the packets arrived.
  The test uses the estimator from RFC 3550, the standard that defines RTP.
- **Packet loss.** The share of packets that never came back.

The test also reports the **R-factor**, a transmission-quality rating. The E-model computes the R-factor first and then maps it onto the MOS scale. The reported R-factor is the raw value, so it tops out at 93.2 and can go negative under heavy loss or delay. Only the MOS mapping clamps.

The voice test is an ordinary test type. You create it, it runs on a schedule,
and the result travels the same path as every other result. [Active
testing](features/active-testing.md) owns scheduling and the other test types.
The code is [`voice.go`](../internal/canary/voice.go).

## How it works

A run has three steps. All of them happen in the sensor, in
`voiceCanary.Run` and `voiceCanary.stream`.

1. **Build and send.** The sensor opens a UDP socket to the target. It sets the
   priority marking on the socket (see [DSCP](#dscp-marking)). Every 20 ms it
   sends one packet. Each packet has a 12-byte RTP header followed by a payload
   of the codec's size. The header carries version 2, the codec's payload type
   number, a sequence number that counts up from 0, a timestamp that advances
   by 160 units per packet (an 8 kHz clock) and a stream ID called the
   SSRC (synchronization source), which the test sets to the run's start time truncated to 32 bits. The number of packets is
   `duration_seconds × 1000 ÷ 20`, so the default 3 seconds sends 150 packets.
2. **Match the echoes.** A reader (a lightweight Go thread) receives every datagram that comes
   back. It drops anything shorter than 12 bytes, anything that is not RTP
   version 2, anything whose SSRC is not this run's SSRC and any sequence number
   outside the range sent. It records the arrival time of the first echo for each
   sequence number. After the last packet the sender waits for stragglers until
   all echoes arrived or until `duration + timeout` has passed.
3. **Score.** The sensor computes the round-trip time (RTT) of each matched
   packet, the loss, the RFC 3550 jitter and then the E-model (next section).

A target that does not echo produces zero matched packets. The test then fails
with `nothing came back from <address> (<n> packets sent): what listens there must
send every packet back, which a phone server does not do`. The
result keeps `packets.sent`, `packets.received` and `loss.ratio` (which is 1),
and omits every `voice.*` metric. The test never invents a score for a silent
target ([`TestVoiceNoEcho`](../internal/canary/voice_integration_test.go)).

## The model

A MOS looks authoritative, so the test says what it computed. It uses a
deliberately simplified, transport-only E-model and labels each result with
`voice.model = itu-t-g107-e-model-simplified`. This is what the code computes
([`eModelR`](../internal/canary/voice.go), `mosFromR`, `jitterBufferMs`,
`rfc3550JitterMs`).

| Step | Formula | Notes |
| --- | --- | --- |
| One-way delay `d` (ms) | `d = RTT_avg ÷ 2 + codec delay + jitter buffer` | An echo cannot measure one-way delay, so the test estimates it. The result states the method in `voice.one_way_estimate`. |
| Jitter buffer (ms) | `2 × jitter`, at least 40, at most 120 | A real phone holds packets in a small buffer to smooth uneven arrival, at the cost of delay. The test models that buffer. |
| Delay impairment `Id` | `0.024·d + 0.11·(d − 177.3)` when `d > 177.3`, else `0.024·d` | The code's comments name this the ITU-T G.107 delay term. Delay above 177.3 ms costs much more. |
| Loss impairment `Ie,eff` | `Ie + (95 − Ie) × loss% ÷ (loss% + Bpl)` | `Ie` is the codec's own quality cost and `Bpl` is how well it tolerates loss. The formula assumes loss is spread evenly. |
| Rating `R` | `R = 93.2 − Id − Ie,eff` | `93.2` is the G.107 default starting rating. The test adds no advantage factor and no other impairment terms. |
| MOS | `1` if `R ≤ 0`; `4.5` if `R ≥ 100`; else `1 + 0.035·R + R·(R−60)·(100−R)·7×10⁻⁶` | The code's comments name this the G.107 Annex B mapping. |
| Jitter (ms) | for each pair of consecutive received packets, `J += (\|D\| − J) ÷ 16` | `D` is the change in transit time between the two packets. RFC 3550 section 6.4.1. |

**Codec presets.** A codec is the encoder that turns speech into packets. The
test supports two, both narrowband (8 kHz audio).

| `codec` | Payload type | Packet rate | Payload | Codec delay | `Ie` | `Bpl` |
| --- | --- | --- | --- | --- | --- | --- |
| `g711` (default) | 0 | 50 per second | 160 bytes | 20 ms | 0 | 25.1 |
| `g729` | 18 | 50 per second | 20 bytes | 25 ms | 11 | 19 |

G.711 sends 160 bytes of payload per 20 ms packet and G.729 sends 20, and G.729's `Ie` is 11 against 0, so its score starts lower. The `93.2` starting rating is the narrowband
model, so wideband (HD voice) codecs such as G.722 and Opus are not supported.
The test rejects any other codec name.

**A worked calculation.** Take a G.711 call with an average RTT of 20 ms and 1
ms of jitter. The jitter buffer is `max(40, 2 × 1) = 40` ms. The one-way delay
is `20 ÷ 2 + 20 + 40 = 70` ms. The delay impairment is `0.024 × 70 = 1.68`. With
no loss the loss impairment is 0, so `R = 93.2 − 1.68 − 0 = 91.5` and the MOS is
4.37. Add 5% loss and the loss impairment becomes `95 × 5 ÷ (5 + 25.1) = 15.78`.
Then `R = 75.7` and the MOS falls to 3.85. The same call with G.729 and 5% loss
scores 3.25. These numbers come from evaluating the formulas above by hand. The
tests assert the same behavior: a clean G.711 loopback call scores between 4.0
and 4.5, loss lowers the MOS, delay past 177.3 ms lowers R by at least 15 points
and G.729 scores below G.711
([`voice_test.go`](../internal/canary/voice_test.go),
[`voice_integration_test.go`](../internal/canary/voice_integration_test.go)).

## Call another of your sensors

The simplest far end of a call is a sensor of your own, in the other office for example.
Nothing has to be set up there. In the console, choose **Targets & Tests → New test**, the
type **Voice call**, **Another of your agents** as the far end, the agent to call and the
agents that call it. From the command line, with the IDs that `probectl agent list` shows:

```sh
probectl test create --name "call hq to branch" --type agent --target <agent to call> \
  --param source_agents=<calling agent>,<another one> --param measure=voice
```

It is an [agent test](path-discovery.md#agent-to-agent-paths) that places a call in place
of its pings, so its route is traced as well. `codec`, `duration_seconds` and `dscp` mean the
same as below, and `port` is the UDP port that the called sensor answers on: 5004 unless
you choose another from 1024 to 65535. A firewall between the two has to let that port
through.

**Who gets an answer.** The called sensor listens only while an enabled test calls it. It
sends back only packets that prove themselves with the call key of its [tenant](glossary.md#tenant), and says
nothing to all others, so nobody can find it by asking or make it send traffic elsewhere.
The [control plane](glossary.md#control-plane) derives that key for each tenant, and puts it
into the signed test set that only the tenant's sensors get, over [mTLS](glossary.md#mtls) ([`voice_answer.go`](../internal/canary/voice_answer.go),
[`source.go`](../internal/testsync/source.go)). The proof takes the place of the first 16
bytes of sound, so the packets keep the size of a real call. A sensor whose
`test_sync.allowed_types` leaves out `voice` neither calls nor answers.

A sensor that cannot listen, because something else on its computer uses the port, says so:
the test shows **Refused by agents** with `call_port_unavailable`. A call that gets no
answer at all fails with `the agent at <address> did not answer the call`, and names the
port. Sensors older than v0.7.11 do not know the setting: they ping, and do not answer.

[`TestCallsBetweenAgentsRealStack`](../internal/testsync/call_realstack_integration_test.go)
runs this on the shipped programs for two tenants on one machine, and shows that the key of
one tenant opens nothing at the other's sensor.

## Create a voice test to an echo

The example below follows one test: a sensor in your [tenant](glossary.md#tenant)
measures a media server at `pbx.example.com`, UDP port 5004.

```json
POST /v1/tests
{"name": "voip to pbx", "type": "voice", "target": "pbx.example.com:5004",
 "interval_seconds": 60, "timeout_seconds": 3,
 "params": {"codec": "g711", "duration_seconds": "3", "dscp": "46"}}
```

The same test from the command line (the flags are in the [getting-started
reference](getting-started.md#step-4-create-a-test)):

```sh
probectl test create --name "voip to pbx" --type voice \
  --target pbx.example.com:5004 --interval 60 --timeout 3 \
  --param codec=g711 --param duration_seconds=3 --param dscp=46
```

The [control plane](glossary.md#control-plane) validates `type` against the shared test schema, which lists
`voice` ([`openapi.json`](../internal/control/openapi.json)). The sensor builds
the test with `NewVoice` and refuses it if a parameter is invalid. The agent registers the voice test type
([`main.go`](../cmd/probectl-agent/main.go)).
This page shows no response body, because it was not recorded against a live control plane.

| Parameter | Default | Valid values | Meaning |
| --- | --- | --- | --- |
| `target` | none, required | `host:port`, or a host with a `port` parameter | Where to send the packets. The port has no default. |
| `port` | none | 1 to 65535 | Used only when `target` has no port. |
| `codec` | `g711` | `g711`, `g729`, case-insensitive | The preset in the table above. Any other value fails with `unknown codec`. |
| `duration_seconds` | `3` | integers 1 to 10 | Length of the simulated call. At 50 packets per second, 1 second sends 50 packets and 10 seconds send 500. |
| `dscp` | `46` | integers 0 to 63 | The priority marking. `0` sets none. |
| `timeout_seconds` (test field) | `3` | 1 to 300 | Extra time the sender waits for late echoes after the last packet. It does not shorten the call. |

An out-of-range or non-integer value fails at build time with a message such as
`out of range [1,10]`. The message begins with `icmp:` for every integer
parameter, because the shared helper `intParam` has that prefix hard-coded (see
[Known limits](#known-limits)). Interval, scheduling and the other test
fields are in [Active testing](features/active-testing.md).

By default the SSRF guard refuses loopback, private (RFC 1918 and ULA), link-local (including cloud metadata), multicast, unspecified, `0.0.0.0/8`, carrier-grade NAT (`100.64.0.0/10`), special-use IPv4 (`192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`) and broadcast addresses. It also refuses ambiguous numeric hosts such as `2130706433` or `0x7f000001` when the test is built, and re-checks the resolved addresses when it dials ([`ssrf.go`](../internal/canary/ssrf.go)).
[Configuration](configuration.md#when-to-set-allow_private_targets-true) explains
the Server-Side Request Forgery (SSRF) guard, the sensor setting and the
per-test override.

### What the target must do

The target must send each datagram back to the sender unchanged. A phone server does not do
that: it answers only calls that were set up with it. A plain UDP echo service does. On a
Linux computer at the far end, one line starts one, with `socat` from your distribution:

```sh
socat -T 30 UDP4-LISTEN:5004,fork,reuseaddr,range=10.0.0.0/8 PIPE
```

It returns whatever reaches it, so let only your sensors reach it: `range` is their network
(`198.18.0.0/15` for those of the trial), and everybody else is refused. A voice test of the console then has the target
`<that computer>:5004`.

The integration test uses a loopback socket that copies
every datagram back
([`TestVoiceRTPEcho`](../internal/canary/voice_integration_test.go)).

The brokered agent-to-agent (a2a) responder cannot serve as a voice target. It drops every
datagram that lacks a valid message-authentication code for its session, so it
never echoes RTP packets
([`serveUDP`](../internal/canary/a2a.go)). Where you can place a sensor, call that sensor
instead ([above](#call-another-of-your-sensors)); otherwise run a UDP echo service next to the
phone system or on a host in the far site.

### DSCP marking

The Differentiated Services Code Point ([DSCP](glossary.md#dscp)) is a 6-bit
priority tag in the IP header. Expedited Forwarding (EF), value 46, is the class
voice conventionally uses, so 46 is the default. The sensor shifts the value into
the type-of-service byte of the socket (the IPv6 traffic-class byte for IPv6
targets). Marking happens on Linux only, and the sensor ignores a failed
`setsockopt`, so a refused marking does not fail the test. On other operating
systems the test sends unmarked packets
([`dscp_linux.go`](../internal/canary/dscp_linux.go),
[`dscp_other.go`](../internal/canary/dscp_other.go)). The test does not read the
marking back, so it cannot tell you whether the network kept it.

## Read the result

Each run produces one result. These are its fields.

| Field | Kind | Meaning |
| --- | --- | --- |
| `voice.mos` | metric | MOS, 2 decimals. Present only when at least one echo returned. |
| `voice.r_factor` | metric | R, 1 decimal. |
| `voice.jitter.ms` | metric | RFC 3550 jitter, 3 decimals. |
| `voice.one_way.ms` | metric | The estimated one-way delay `d`, 2 decimals. |
| `voice.loss.pct` | metric | Loss as a percentage, 2 decimals. |
| `rtt.min.ms`, `rtt.avg.ms`, `rtt.max.ms`, `rtt.stddev.ms` | metric | Round-trip statistics over matched packets. |
| `loss.ratio`, `packets.sent`, `packets.received` | metric | Loss from 0 to 1 and the packet counts. Present even when nothing returned. |
| `jitter.ms` | metric | A second jitter figure: the mean absolute difference between consecutive RTTs. It is not the RFC 3550 estimator. Use `voice.jitter.ms` for voice. |
| `voice.codec` | attribute | The codec name. |
| `voice.model` | attribute | `itu-t-g107-e-model-simplified`. |
| `voice.method` | attribute | `rtp-udp-echo-reflection`. |
| `voice.one_way_estimate` | attribute | `rtt/2 + codec + jitter buffer`, the method behind `voice.one_way.ms`. |
| `probectl.voice.jitter_buffer_ms` | attribute | The modeled jitter buffer, in whole milliseconds. |
| `network.transport`, `server.address`, `server.port` | attribute | `udp`, and the target host and port. |

The table names the raw result attributes used by the UI. In [OTLP](glossary.md#otlp) export,
`voice.codec`, `voice.model`, `voice.method` and `voice.one_way_estimate` become
`probectl.voice.codec`, `.model`, `.method` and `.one_way_estimate` respectively;
the raw result remains unchanged ([OTel mapping](otel-mapping.md)).

The results of a test in the web interface say in a word how a call would sound, with the
MOS beside it: 4.0 and above is good, 3.6 and above is fair, and anything lower is poor.
Below it are the packets that came back, the jitter and the delay. **How the score is made**
opens to the R-factor, the codec, the model and the one-way method ([`ResultDetail.tsx`](../web/src/routes/ResultDetail.tsx)). For a run with
no echoes it shows `nothing came back, so there is nothing to score` in place of the MOS and
keeps the packet counts. The history above it draws how a call would have sounded over
time, with jitter, round trip and loss one choice away
([`TestHistory.tsx`](../web/src/routes/TestHistory.tsx)). The form for a new test offers both types
([`testForm.ts`](../web/src/routes/testForm.ts)).

The model label stays on every result so a computed score is never mistaken for
a measured listening test.

## Known limits

- **No real call.** The voice test sends RTP and measures its transport, and the SIP
  test asks whether the server answers. Neither registers a phone, dials or tears down a
  call, or carries real audio. They cannot see problems that exist only
  while a call is set up, or in the codec software.
- **Narrowband codecs only.** `g711` and `g729`. Wideband codecs need a different
  model, which the test does not implement.
- **Estimated delay.** One-way delay is half the RTT plus modeled terms, so an
  asymmetric path is not reflected.
- **Even-loss assumption.** The loss formula treats lost packets as spread out.
  The test has no burst-loss term.

## Where the facts live

- Test scheduling, intervals and the other test types: [Active testing](features/active-testing.md).
- Where sensors run and how they get tests: [Deploying agents](deploying-agents.md).
- Configuration keys, including `allow_private_targets`: [Configuration](configuration.md).
- Terms: [RTP](glossary.md#rtp), [MOS](glossary.md#mos), [jitter](glossary.md#jitter), [DSCP](glossary.md#dscp).
