# Watch your addresses with your own BGP routers

> - **Kind:** How-to
> - **What it is:** The steps that let one of your own [BGP](glossary.md#bgp) (Border Gateway Protocol) routers tell probectl its routes, and what you then hear: somebody else announces your addresses, a route is lost, a way changes, or a session ends.
> - **Why it exists:** Your own router is the first to hear that a stranger announces your addresses, because its neighbors tell it within seconds. Public route tables show the same minutes later, or never, when the announcement stays in one region.
> - **Use it when:** You have address space of your own, or a router with more than one provider, and that router is a Linux computer or can run a Linux program.
> - **Read before:** [BGP and routing monitoring](bgp.md), for the words of this page. You also need a running [control plane](glossary.md#control-plane), such as [the server install](server-install.md).
> - **Read after:** [Prefix visibility](bgp-prefix-visibility.md), for what the rest of the internet sees, and [AS-path history](bgp-as-path-history.md), for every recorded way.

A router can tell another program what it hears. The language for that is [BMP](glossary.md#bmp) (BGP Monitoring Protocol, RFC 7854), and FRRouting speaks it. BMP has no encryption and no password. So the router tells an agent on its own computer, and the agent passes it on over the encrypted connection that it has already. You need no extra port, no extra program and no certificate for the router.

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
    subgraph R["The router's computer"]
        FRR["FRRouting"] -->|"BMP, 127.0.0.1:1790"| A["probectl-agent"]
    end
    A -->|"mTLS, port 9443"| CP["Control plane"]
    CP --> W["Compared with the<br/>prefixes you watch"]
    W --> I["Incident and message"]
```

## 1. Connect the router

Open **Planes**, then **BGP**, and press **Connect a BGP router**. The dialog has every command of this section, with your server's address and a key already in it. It also says when the router has arrived.

**An agent on the router's computer.** If there is none yet, the dialog makes the install command. It is the usual one ([Agent enrollment](agent/enrollment.md)) with `--routes` at its end. If there is an agent already, this turns it on:

```sh
sudo probectl-agent routes on
```

The agent restarts and waits on `127.0.0.1`, port 1790. An agent in Docker needs the setting `PROBECTL_AGENT_ROUTES_LISTEN=127.0.0.1:1790` and the network of the computer (`--network host`). `sudo probectl-agent routes off` ends it.

**The router.** Two commands tell FRRouting what to report, and where to:

```sh
sudo vtysh -c 'configure terminal' -c 'router bgp' -c 'bmp targets probectl' \
  -c 'bmp monitor ipv4 unicast loc-rib' -c 'bmp monitor ipv6 unicast loc-rib'
```

```sh
sudo vtysh -c 'configure terminal' -c 'router bgp' -c 'bmp targets probectl' \
  -c 'bmp monitor ipv4 unicast post-policy' -c 'bmp monitor ipv6 unicast post-policy' \
  -c 'bmp connect 127.0.0.1 port 1790 min-retry 1000 max-retry 30000' \
  -c 'end' -c 'write memory'
```

The first one asks for the routes that the router uses, the second for those that its neighbors announce. An older FRRouting, such as the 8.4 of Debian 12, answers `Unknown command` to the first one. Go on with the second. Only which of its routes the router uses stays unknown.

If FRRouting does not know the word `bmp` at all, its module is not loaded. Add `-M bmp` to the line `bgpd_options` in `/etc/frr/daemons` and restart FRRouting. That interrupts its sessions for a moment, so pick a quiet time.

**What you should see.** Within a minute the card **Your routers** shows the router with its neighbors, and how many networks each of them announces. We tried these commands with FRRouting 8.4.4, 10.3 and 10.7.1.

## 2. Watch your networks

On the same page, look up your own address block, such as `198.51.100.0/24`, and press **Watch this prefix**. Say which networks may announce it: your own number, and a provider that does it for you. Then choose what to hear of.

| You hear that | When |
| --- | --- |
| Another network announces it, or a part of it | At once, from the router. The [incident](glossary.md#incident) is critical |
| It is announced against its signed origin | At once, if the list of signed origins is on ([RPKI](glossary.md#rpki), Resource Public Key Infrastructure) |
| A router has no route to it any more | At once |
| A router reaches it another way than before | At once. This is off until you choose it. It is meant for networks of others, such as a cloud that you depend on |
| A router lost its session with a neighbor | After a minute, for every router that is connected. It is critical when no other session is left |
| A router does not tell its routes any more | After five minutes. It is critical when no other router and no public table watches your networks. The list says **Nobody watches it now** at once |
| The list of signed origins is too old, so nothing is compared with it | Within ten minutes, if you asked to hear of invalid announcements |

The watch also reads the public tables, if you turned them on. They come every 15 minutes. Who gets a message is a choice of its own: see [Channels](alerting.md#channels).

## 3. When the alarm comes

The message names who announces which network, which router heard it from whom, and whether that router sends its own traffic there. An older router, such as FRRouting 8.4 of Debian 12, does not tell what it chose. If the route in question is its only one to exactly that network, its traffic goes there, and the message says that. Otherwise it says that the router does not tell. With a current list of signed origins the message also names whom they allow, and up to which length. The incident has a button, **See who announces it now**. It leads to the prefix on this page, where **As your own routers have it now** is read anew every ten seconds. So you see whether it is still so. When the announcement is gone, the incident says since when, and the last message begins with "Over:".

**What to do first** is on the same page:

1. Ask whether it is yours after all. A provider, or a service that filters attacks, may announce your addresses for you.
2. Ask the networks on the path to filter the announcement, the nearest first.
3. Write to the network that announces it. Its contacts are in PeeringDB and in the public register of network numbers (whois).
4. If it is a smaller part of your network, routers prefer it to yours. You win the traffic back by announcing the same part yourself. Look at your signed origin (a [ROA](glossary.md#roa), route origin authorization) first: if it does not allow that length, others drop your announcement, too.
5. Let your own routers refuse your own networks from outside.

probectl does none of this for you. It never changes a route.

## Find routes that break their signed origin

**Your routers** also lists every route that breaks a signed origin, with the router that has it and whether the router uses it. It needs the list of signed origins. There are two ways to it:

- **The public list.** Turn on **Signed route origins** there. The server downloads it every two hours.
- **Your own validator**, such as Routinator, rpki-client or a cache with an export in JSON. Nothing goes to the internet. Fetch the export in a timer on the server, and hand it over. A list counts for two hours after it was made, so do it every ten minutes:

```sh
sudo tee /etc/systemd/system/signed-origins.service >/dev/null <<'EOF'
[Service]
Type=oneshot
User=you
ExecStart=/bin/sh -c 'curl -fsS -o /tmp/origins.json http://validator.example.com:8080/rpki.json && /home/you/probectl-server/server.sh signed-origins /tmp/origins.json'
EOF
sudo tee /etc/systemd/system/signed-origins.timer >/dev/null <<'EOF'
[Timer]
OnCalendar=*:0/10
[Install]
WantedBy=timers.target
EOF
sudo systemctl enable --now signed-origins.timer
```

The first list restarts the server, and every other one counts within a minute. `./server.sh signed-origins off` goes back. Without `server.sh`, `PROBECTL_FLOW_ENRICH_RPKI_FILE` names the file ([Configuration](configuration.md)).

On the command line:

```sh
probectl bgp routes --query rpki=invalid
probectl bgp routes --query network=198.51.100.0/24
```

## How it works, and what it refuses

- **Only this computer.** The agent takes BMP on a loopback address. It refuses to start with any other ([`routes.go`](../internal/agent/routes.go)). Whoever can log in to the router's computer could speak there in the router's name, as they could change the router itself.
- **The [tenant](glossary.md#tenant) comes from the agent's certificate**, never from what the router says ([`route_feed.go`](../internal/agenttransport/route_feed.go)). The identity is checked again with every piece, so a revoked agent loses its feed at once.
- **What a router says is untrusted.** One message has at most 1 MiB. One agent takes four routers at a time, and one server 64 of a tenant. A router can have 4,096 neighbors, and a path 255 networks. What is beyond that, or cannot be read, is counted and shown.
- **It is read as fast as the tenant may send**, which is 2 MiB a second unless you [change it](configuration.md). A router with a big table waits for its turn, and nothing of it is lost ([Fairness](fairness.md)).
- **A million routes of each router are kept**, in the tenant's part of the database. A route by way of 16 networks or more counts as two or more, because the whole path is kept with it. Routes to the prefixes you watch are kept beyond the million, up to 20,000 more. Older ways are in [AS-path history](bgp-as-path-history.md).
- **Eight routers of each agent are remembered.** A router is known by the name that it gives itself, and FRRouting in a container has another one each time that the container is made anew. Those that are gone the longest are forgotten, with their routes. Give the container a fixed `hostname`, and it stays the same router.
- **In a trial with an agreed end**, nothing that a router says after that time is kept ([Prospect assessments](provider-console.md#prospect-assessments)).
- **The [Topology](topology.md) map shows the networks that your routers know**, and who announces each. A stranger's announcement is there within half a minute, and leaves it when it is over. A router with the table of the whole internet would fill the map, so with more than 1,000 networks only the ones you watch are on it.
- **Nothing is lost when a connection ends.** The router tells its whole table to the next one, and the routes from before stay until they are confirmed or gone. When you update the server, routers come back by themselves within half a minute.

A router that is a device of its own cannot run an agent. For one that speaks BMP over [TLS](glossary.md#tls) (Transport Layer Security), or behind a proxy for it, there is the BMP listener: see [Deploying BGP monitoring](bgp-deploy.md#part-2-your-own-routers-through-the-bmp-listener). BIRD speaks BMP only if it was built with it, and the package of Debian 13 was not.

## When something is wrong

| You see | Why | What to do |
| --- | --- | --- |
| No router after a minute | The router does not connect | `sudo vtysh -c 'show bmp'` names the target and its state. `journalctl -u probectl-agent -n 20` says what the agent hears |
| `the router on this computer cannot be heard` in the agent's log | Something else uses the port | `sudo probectl-agent routes on --listen 127.0.0.1:1791`, and the same port in the router |
| `the control plane does not take the routes` | The server is older than v0.7.16, too many routers are connected, or the agreed time of a trial is over | Update the server first, then the agents |
| Down since, at a neighbor | The session ended, for the reason in the incident | Look at that session on the router. probectl only tells |
| Not connected | The router stopped, or no longer speaks to the agent | Start it again. A router that is no more can be removed in the menu of its row |
| No neighbor of the router announces it | The router does not say which networks it announces itself, as FRRouting 8.4 with none configured | Nothing. An announcement by somebody else still raises the alarm |

## Reference

| Route | CLI (command-line interface) | Permission |
| --- | --- | --- |
| `GET /v1/bgp/routers` | `bgp routers` | `events.read` |
| `DELETE /v1/bgp/routers/{id}` | `bgp router-remove ID` | `agent.write` |
| `GET /v1/bgp/routes` | `bgp routes` | `events.read` |

They are in the `preview` stage of the [API](glossary.md#api) (application programming interface). The name of a router's agent, and whether it is online, are in the answer for somebody who may read agents (`agent.read`). `network` takes an address or a prefix, and `rpki=invalid` asks for the routes that break a signed origin. An answer has at most 1,000 routes and says so when there are more.

The signals have these kinds, and each that lasts also gets an end, `bgp.over`:

| Kind | Severity |
| --- | --- |
| `bgp.possible_hijack` | critical |
| `bgp.rpki_invalid` | warning |
| `bgp.visibility_lost` | critical |
| `bgp.path_change` | warning. It happened once and has no end |
| `bgp.neighbor_down` | warning, or critical when no session is left |
| `bgp.feed_lost` | warning |
| `bgp.origins_old` | warning |

**Covers:** F6
