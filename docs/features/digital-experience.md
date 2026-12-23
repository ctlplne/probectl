# Digital experience monitoring (from the user's edge)

> - **Kind:** Concept
> - **What it is:** The map of probectl's user-experience tools: browser synthetic tests, the endpoint agent, real user monitoring ([RUM](../glossary.md#rum)), voice tests and Transport Layer Security ([TLS](../glossary.md#tls)) posture. It shows what each one sees, how they relate and which one answers which question.
> - **Why it exists:** A service can look healthy from the data center and still feel broken to the person using it. No single tool sees the whole path, so you need to know which view answers "is it us, or is it the user's connection?"
> - **Use it when:** A user reports slowness or a bad call and you need to pick the right measurement, or you are learning how the user-edge tools fit together before reading one of them in depth.
> - **Read before:** [Active testing](active-testing.md) — how scheduled tests are created, run and read.
> - **Read after:** The page for the tool you picked: [Browser synthetic](../browser-synthetic.md), [RUM convergence](../rum.md), [Endpoint DEM](../endpoint-dem.md), [Voice](../voice.md) or [TLS observability](../tls-observability.md).

## The idea

Digital experience monitoring ([DEM](../glossary.md#dem)) is measuring service quality from where the user is, not from where the server is. Server-side tests are like checking the water pressure at the street main. The main can read perfect while the kitchen tap is dry.

probectl has no single DEM switch. It has five tools. Each sits at a different **vantage point**, and each is blind where the others can see.

| Tool | Where it measures from | What it sees | What it cannot see |
| --- | --- | --- | --- |
| [Browser synthetic](../browser-synthetic.md) | A scheduled [sensor](../glossary.md#sensor) you place, running a scripted web transaction | Per-step timings of a login or checkout, and, with the rendered driver, a PNG of the failed step | A user whose problem the script does not exercise |
| [RUM](../rum.md) | The browsers of your real visitors | Page timings and errors that real people hit | Anyone who did not consent, and any page with no script |
| [Endpoint agent](../endpoint-dem.md) | A user's own device | Wi-Fi (wireless network) signal, home gateway, internet service provider (ISP) path and session timings, and which layer is closest to the fault | Devices that do not run the agent |
| [Voice test](../voice.md) | A sensor, sending [RTP](../glossary.md#rtp) (Real-time Transport Protocol) packets to an echoing target | A modelled call score (mean opinion score, [MOS](../glossary.md#mos), [jitter](../glossary.md#jitter), loss) | A real listening test |
| [TLS observability](../tls-observability.md) | The handshake a probe already made: an HTTPS synthetic test (`http` source) or host capture with extended Berkeley Packet Filter ([eBPF](../glossary.md#ebpf)) (`ebpf` source) | Certificate expiry, protocol version, cipher, trust | A target that neither source observes |

## How the pieces relate

The tools fall into three groups by who produces the measurement.

1. **Sensor-side, scheduled.** Browser synthetic and voice are test types. A [tenant](../glossary.md#tenant) creates them like any other test ([Active testing](active-testing.md)), and a sensor runs them on an interval. They answer "can a robot reach it, and how fast?" You decide where the robot sits.
2. **Browser-side, passive.** RUM runs inside your visitors' browsers. A small script ([`probectl-rum.js`](../../web/public/probectl-rum.js)) posts one beacon per page view to `POST /ingest/rum`. It answers "are humans being hurt?" You do not choose where the observer sits. The visitors do.
3. **Device-side, attributing.** The endpoint agent (`probectl-endpoint`) runs on the user's device and publishes to its own topic, `probectl.endpoint.results`. It answers "whose fault is the last mile?" by blaming the closest impaired layer: Wi-Fi, then local network, then ISP, then the wider network.

TLS observability is not a separate vantage point. Each observation carries a `source` of `http` or `ebpf` ([`internal/threat/model.go`](../../internal/threat/model.go)), and it opens no new connection ([TLS observability](../tls-observability.md#how-it-works)).

Three links join the tools:

- **Synthetic and RUM join on `host`.** The [control plane](../glossary.md#control-plane) combines RUM beacons with `http`, `https` and `browser` test outcomes for the same host into one convergence verdict ([RUM convergence](../rum.md#what-rum-is-and-what-the-verdict-means)).
- **Every tool is tenant-scoped.** Each has its own admission rule: a RUM key, an enrolled sensor's certificate, or, for endpoint results on the direct-bus route, a tenant lane or a registry check ([RUM](../rum.md#ingest-hardening-guardrail-12), [Endpoint DEM](../endpoint-dem.md#who-vouches-for-the-device)).
- **The endpoint agent and RUM do not share a join key.** The endpoint verdict is per device and the RUM verdict is per application and host. Compare them yourself.

All five are observe-only: they measure and report, and none blocks or reroutes traffic. Their data goes to your own systems and never leaves the operator's network. The default browser driver needs no browser engine, so it runs anywhere a sensor runs, including air-gapped networks.

## Which tool answers which question

| You ask | Start with | Then |
| --- | --- | --- |
| "Is the site up and how fast is a login right now, from my sensors?" | Browser synthetic | Add RUM to learn whether real users see the same |
| "Are real users hurting, or only my robot?" | RUM, read through the convergence verdict | If `user_only_synthetic_blind`, add a synthetic test for that host |
| "One remote employee is slow. Is it their Wi-Fi, their ISP or us?" | Endpoint agent on that device | Compare with a synthetic test from a sensor near your service |
| "Would a call between these sites sound good?" | Voice test | Read the model caveat in [Voice](../voice.md) |
| "Is a certificate about to expire, or a server on an old TLS version?" | TLS observability | Point an HTTPS test at the target first |

## One scenario

A remote employee says the storefront is slow. Each tool answers a different part:

1. `GET /v1/rum` tells you whether real visitors to the storefront host are affected.
2. `GET /v1/endpoints` tells you what that employee's device sees, and which layer the agent blames.
3. A browser synthetic test from your sensors tells you whether the transaction itself is slow from where you placed them.

An empty answer from any step means "not measured", not "fine". An empty RUM view can mean no consented visitors. An empty endpoint list can mean no device runs the agent. The endpoint and TLS routes return `collector_running: false` to tell an unwired consumer from an empty fleet ([Endpoint DEM](../endpoint-dem.md#the-fleet-surface), [TLS observability](../tls-observability.md#the-posture-surface)).

## Routes at a glance

| Route | Method | What it serves | Detail |
| --- | --- | --- | --- |
| `/ingest/rum` | POST | Beacon ingest. Outside the session-authenticated application programming interface ([API](../glossary.md#api)). Opt-in: `BuildRUM` returns nothing unless `PROBECTL_RUM_ENABLED` is set ([`rumapi.go`](../../internal/control/rumapi.go)), and the ingest answers 503 while unwired. | [RUM convergence](../rum.md#ingest-hardening-guardrail-12) |
| `/v1/rum` | GET | Convergence verdicts and reject counters, per tenant | [RUM convergence](../rum.md) |
| `/v1/endpoints` | GET | The endpoint fleet, from a tenant-scoped snapshot | [Endpoint DEM](../endpoint-dem.md#the-fleet-surface) |
| `/v1/tls/posture` | GET | Latest TLS posture per target | [TLS observability](../tls-observability.md#the-posture-surface) |

Browser and voice tests have no route of their own. You create them as tests of type `browser` and `voice`. Every route above is in [`openapi.json`](../../internal/control/openapi.json). RUM settings (`PROBECTL_RUM_ENABLED`, `PROBECTL_RUM_APPS`, `PROBECTL_RUM_RATE_PER_MIN`) are documented in [Configuration](../configuration.md).

## What is shipped

The [product contract](../contract/product-contract.json) holds the delivery status.

| Capability | Contract row | Status | Note |
| --- | --- | --- | --- |
| Browser synthetic | F15 | delivered | The default driver sends Hypertext Transfer Protocol ([HTTP](../glossary.md#http)) requests and does not render. Rendered checks use the separate `probectl-browser-agent` image, which the [Dockerfile](../../deploy/docker/Dockerfile.browser-agent) builds from `./cmd/probectl-agent` plus the Playwright worker (see [Browser synthetic](../browser-synthetic.md#rendered-transactions-the-browser-agent-image)). The contract marks parts of F15 as pending: the HTTP API transaction preview and the rendered Core Web Vitals preview, which [Browser synthetic](../browser-synthetic.md#synthetic-core-web-vitals) describes. |
| Endpoint agent (DEM) | F16 | delivered | The contract's evidence is a Linux test. The code has Wi-Fi collector files for Linux, macOS and Windows, and a CI workflow builds macOS and Windows stand-in packages ([`endpoint-package-standins.yml`](../../.github/workflows/endpoint-package-standins.yml)). [Endpoint DEM](../endpoint-dem.md) states which systems are supported. |
| RUM | F20 | delivered | Opt-in inbound surface. |
| Voice / RTP | F21 | delivered | Transport-only model. |
| Last-mile / Wi-Fi / ISP diagnostics | F46 | delivered | Proven on a Mac's own wireless link. Linux and Windows Wi-Fi readers are tested on recorded output only. The agent also says whether a VPN is in use and what goes through it ([Endpoint DEM](../endpoint-dem.md#which-systems-the-repository-supports)). |

To put the endpoint agent on one laptop, open **Endpoints → Add a laptop** in the console. For a fleet, follow [Deploying the endpoint agent](../endpoint-deploy.md), a how-to with two delivery routes.

## Limits

- **This is not application performance monitoring.** There are no distributed traces, no session replay and no user-journey reconstruction. RUM is page-level vitals and errors ([RUM convergence](../rum.md#what-rum-does-not-do)).
- **The endpoint agent is privacy-gated.** It drops geolocatable identifiers before a sample leaves the device ([Endpoint DEM](../endpoint-dem.md#privacy--it-runs-on-someones-personal-device)).
- **A RUM key is public.** It routes a beacon to a tenant. It is not a credential ([RUM convergence](../rum.md)).
- **A voice score is a model.** It is not a listening test ([Voice](../voice.md)).
