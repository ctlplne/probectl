# Install on one server

> - **Kind:** How-to
> - **What it is:** The way to run probectl for good on one Linux server with Docker: two commands, four questions, and then accounts, certificates, agents, routers, updates, backups and restores on that server.
> - **Why it exists:** The [trial](getting-started.md#path-a-try-it-on-your-computer) is for one computer, and nobody else can reach it. The [installer](ops/install-front-door.md) deploys to [Kubernetes](glossary.md#kubernetes). Most networks need neither: they need one server that people and [sensors](glossary.md#sensor) reach, that keeps its data, and that nobody has to look after.
> - **Use it when:** You want probectl for one organization on one server, or you have it there and want to update it, back it up, move it or change its certificate.
> - **Read before:** Nothing: this is a starting page. The [trial](getting-started.md) shows in a minute what probectl does.
> - **Read after:** [Admin](admin.md), for people and roles, and [Deploying agents](deploying-agents.md), for every kind of sensor.

## What you need

- A Linux server with [Docker](https://docs.docker.com/engine/install/) and Compose v2, 4 GB of memory and
  20 GB of free disk. A virtual machine is fine.
- A name under which people and agents reach it, such as `probectl.example.com`. An
  address works too.
- Open ports on the server:

| Port | Who comes in |
| --- | --- |
| [TCP](glossary.md#tcp-and-udp) (Transmission Control Protocol) 443 | People, with a browser. Agents, once, when they join |
| TCP 9443 | Agents, with their measurements |
| TCP 5556 | People, to sign in, if they have accounts on this server |
| TCP 9444 | AI applications, once you let them ask: [below](#ai-applications-and-a-model-of-your-own) |
| UDP (User Datagram Protocol) 2055, 4739, 6343 | Routers that send [NetFlow](glossary.md#netflow), [IPFIX or sFlow](glossary.md#netflow) |

Two things are useful and not needed: a certificate for that name, and a sign-in
service with [OpenID Connect](glossary.md#sso), such as Entra ID, Okta, Google or Keycloak.

## Start it

```sh
curl -fsSL https://github.com/ctlplne/probectl/releases/latest/download/probectl-server.tar.gz | tar xz
cd probectl-server
./server.sh
```

It asks four questions, and Enter takes what is in brackets:

1. **Under which name do people reach this server?** Agents and browsers use it too.
2. **A certificate file for that name, if you have one.** It wants the certificate and its
   private key in PEM form (they start with `-----BEGIN`). The certificates between it and its authority
   belong into the same file, often called `fullchain.pem`. If the authority is your company's own, it wants the
   certificate of that authority too. Without one, the server makes its own.
3. **How do people sign in?** With an account that you make on this server, or with your
   sign-in service. For the second, the script prints the redirect address to enter there and asks
   for the issuer address, the client ID and the client secret.
4. **Your email address.** You are the first administrator.

The first start downloads about 600 MB and takes a few minutes. After that it takes about a minute.
At the end it says where to go:

```text
probectl is running.

  Open       https://probectl.example.com
  Sign in    you@example.com
  Password   (made for you, and shown here once)
```

**If the server made its own certificate,** browsers warn that they do not know it. The script leaves the
certificate of its authority in `probectl-ca.crt`. Install that file as a trusted authority on your
computers, once. The server renews its certificate by itself and keeps the authority, so nobody has to
do that again. That authority may sign for this server and for nothing else. Agents do not need the file: the
command that installs them carries the fingerprint of the server.

**For a start without questions**, give the answers with the command:

```sh
./server.sh setup --name probectl.example.com --admin you@example.com \
  --cert probectl.crt --key probectl.key
```

`./server.sh help` lists all answers. For a sign-in service there are `--issuer` and `--client-id`; the client secret
comes from the environment, as `PROBECTL_OIDC_CLIENT_SECRET`, so that no process list shows it.

## Bring your network in

**Agents.** An agent measures from where it stands: a small computer in each office, a virtual machine in each
cloud. In the console, **Admin & Settings → Agents → Add a test agent** gives one command for that computer, and shows when the agent
has arrived.

**Routers that send flow records.** Point the export of NetFlow at port 2055, of IPFIX at 4739, or of sFlow
at 6343 of this server. The server takes nothing from a router until you accept it: **Planes → Flow** shows
who tries to send, and one click lets them ([Flow](flow.md)).

**Routers and switches to ask.** Tell the server once what it signs in to them with:

```sh
./server.sh device-login core-read
```

It asks for an [SNMP](glossary.md#snmp) (Simple Network Management Protocol) user or community, or a [gNMI](glossary.md#gnmi) user. The
name, here `core-read`, is all that the console ever sees. Then **Planes → Device → Discover devices**
finds the devices in the ranges that you give it, and you tick those to watch ([Device telemetry](device-telemetry.md)).

## Mail

Alerts by mail and the weekly report need a mail server. Tell probectl once which one:

```sh
./server.sh mail
```

It asks for the mail server with its port, for the sender, and for a user and a password if the mail server
wants them. Then it sends a message to the first administrator, or says why that did not work. The mail server
has to offer encryption (STARTTLS, or [TLS](glossary.md#tls) from the first byte on port 465): probectl sends nothing without
it. The authority of your company that you gave with the certificate is trusted here too.

Without questions: `./server.sh mail --server mail.example.com:587 --from probectl@example.com`. With `--user NAME` it
takes the password from the environment, as `PROBECTL_ALERT_SMTP_PASSWORD`.

Slack, Microsoft Teams, PagerDuty and others need nothing here: you add them in the console, under
**Alerts → Notification channels** ([Alerting](alerting.md#channels)).

## Accounts on this server

If people sign in with accounts of this server, you make them here:

```sh
./server.sh user add anna@example.com       # prints a password to hand over
./server.sh user password anna@example.com  # a new password
./server.sh user remove anna@example.com
./server.sh user list
```

A new person may sign in and sees nothing until an administrator gives them a role, in **Admin & Settings → People & roles**
([Admin](admin.md)). These accounts have a password and no second factor. For more than a handful of people use your
sign-in service: run `./server.sh setup` again and choose it.

## Keep it running

| You want to | Do this |
| --- | --- |
| See what runs, until when the certificate is valid, and how much room is left | `./server.sh status` |
| Update | Run the two commands from [Start it](#start-it) again in the same folder: `curl … \| tar xz`, then `./server.sh`. The new files go over the old ones; your answers, your keys and your data stay |
| Change the certificate or the sign-in | `./server.sh setup`. Agents stay connected, also when the new certificate comes from another authority |
| Change the name | `./server.sh setup`. Let the old name lead here too: agents go on asking for the name that they joined under |
| Get back in, if nobody is an administrator any more | `./server.sh setup` with your own address |
| Renew a certificate of yours | The same, with the new files. The server takes it up while it runs |
| Use the command line | `./server.sh cli test list`. It is signed in as you |
| Read what it says | `./server.sh logs`, or `./server.sh logs control` for one part |
| Compare your routers' routes with the list of your own [RPKI](glossary.md#rpki) validator | `./server.sh signed-origins export.json`, from a timer for every new export: see [Your own BGP routers](bgp-own-routers.md#find-routes-that-break-their-signed-origin) |
| Let AI applications ask this server | `./server.sh mcp on`: see [below](#ai-applications-and-a-model-of-your-own) |
| Run a program of yours beside it | Write it as a Compose service into `deploy/compose/own.yml`, and run `./server.sh`. It starts, stops and is backed up with the rest |
| Install a license | `./server.sh license license.json` |
| Change any other setting | Write it into `deploy/compose/control.env`, one `NAME='value'` on each line, and run `./server.sh`. [Configuration](configuration.md) lists them all |
| Stop it, and start it again | `./server.sh stop`, `./server.sh` |
| Remove it with everything it stored | `./server.sh down` |

After a restart of the computer everything comes back by itself, except a program of yours that shares the
network of the [control plane](glossary.md#control-plane), as a model does ([below](#ai-applications-and-a-model-of-your-own)).

## AI applications, and a model of your own

**An AI application asks this server.** Applications such as Claude or an editor with an assistant read other systems
over [MCP](glossary.md#mcp). To let them ask probectl ([MCP server](mcp.md)):

```sh
./server.sh mcp on
```

They ask at port 9444, under the same certificate as your browser. Each needs a token for the [API](glossary.md#api): **Admin & Settings, API tokens, An AI
application (MCP)** makes one that reads what you may read and changes no settings, and shows what to paste into the
application. It still gets no data until an administrator allows that under **Data & retention, AI outside probectl**, because
what it reads leaves this server. `./server.sh mcp off` closes the port again.

If the server made its certificate itself, the application has to trust `probectl-ca.crt`. Many of them read
`NODE_EXTRA_CA_CERTS=/path/to/probectl-ca.crt`.

**A language model answers in the console.** The [assistant](ai-quickstart.md) works without one, by its own rules. With a model on
this server it can put an answer into words, and still nothing leaves the computer.
[Ollama](https://ollama.com) runs such models. Write this into `deploy/compose/own.yml`:

```yaml
services:
  model:
    image: ollama/ollama
    network_mode: service:control
    environment: { OLLAMA_HOST: "127.0.0.1:11434" } # there and nowhere else: by itself it listens to all parts of the server
    cap_drop: ["ALL"]
    volumes: ["model:/root/.ollama"]
    restart: unless-stopped
volumes:
  model: {}
```

and this into `deploy/compose/control.env`:

```sh
PROBECTL_AI_MODEL_PROVIDER='ollama'
PROBECTL_AI_MODEL_ENDPOINT='http://127.0.0.1:11434'
PROBECTL_AI_MODEL_NAME='qwen2.5:7b'
PROBECTL_AI_MODEL_TIMEOUT='5m'
```

Then start it and fetch the model, here one of 4.7 GB:

```sh
./server.sh
docker exec probectl-model-1 ollama pull qwen2.5:7b
```

After a restart of the computer the model has to wait for the control plane, and Docker does not wait. A line in the timetable of
the server (`crontab -e`) starts it then:

```text
@reboot sleep 90 && /opt/probectl-server/server.sh
```

Under each answer stands who wrote it. The model shares the network of the control plane, so take an image that you trust, best by its version and digest. Without a graphics
card a model writes a few words a second and needs 8 GB of memory of its own, so an answer takes minutes. probectl lets it use at most half of the cores, because the databases need the others. If it takes longer than the
time you gave it, or is not there, the rules answer, and the answer says so.

## Backup and restore

A **backup** is one file with everything: users, tests, measurements, flows, [incidents](glossary.md#incident), certificates and
settings. The server keeps running while it is made.

```sh
./server.sh backup /backups --keep 14   # and remove all but the last 14
```

Each part is encrypted with the key of this server before it reaches the backup folder. So a backup alone is worth nothing to
a thief, and nothing to you without the key. Print the key once and put it into your password manager:

```sh
./server.sh keys
```

It also prints the root key of your agents, which can name a new authority for them one day, and asks whether to
remove that one from the server. Say yes once you have both: nothing here needs it, and the server says so itself.

For a backup every night, add a line to the timetable of the server (`crontab -e`), and copy the folder to
another computer:

```text
0 3 * * * /opt/probectl-server/server.sh backup /backups --keep 14
```

**Restore**, on this server after `./server.sh down`, or on another one that has only Docker:

```sh
curl -fsSL https://github.com/ctlplne/probectl/releases/latest/download/probectl-server.tar.gz | tar xz
cd probectl-server
./server.sh restore /backups/probectl-probectl.example.com-20261225T141313Z.backup
```

It asks for the key, puts everything back, and starts. A wrong key, a damaged file, or a part that comes from
another backup ends it before anything runs. The agents come back by themselves as soon as the server's name leads to the new
computer. What was measured between the backup and the failure is not in it.

## What runs, and why

`server.sh` starts the production stack of [`deploy/compose`](../deploy/compose/README.md): four compose files on top of each other, the last of
which, [`server.yml`](../deploy/compose/server.yml), makes the choices for one organization. A license, AI applications and your own `own.yml` add one each. Nothing is hidden: the answers and
the secrets are in `deploy/compose/.env`, readable by you alone.

| Part | What it does |
| --- | --- |
| `control` | The control plane: console, API (application programming interface), [alerts](glossary.md#alert) and reports |
| `postgres` | Users, tests, settings, incidents and the audit trail |
| `clickhouse` | Paths, flows and events |
| `prometheus` | Measurements, for 30 days |
| `nats` | The [message bus](glossary.md#message-bus) between them, which keeps what has not been stored yet |
| `flows`, `devices` | Take flow records from routers, and ask routers and switches. Both take their orders from the console |
| `accounts` | The accounts of this server. Not there with a sign-in service of your own |
| `front-renewal` | Renews the certificate that the server made for itself |
| `audit-retention` | Removes audit records after their time, only once they were exported and signed |

Every connection is encrypted and checked, also between these parts ([guardrails G7-12](guardrails.md)). They use certificates
of their own, so yours needs no name but the name of the server. Only the ports in the table above are open
to the network.

Three things that end installations after a year were taken care of, because nobody may be there to do it: the
server's own certificate renews itself, the certificates between the parts and the authority of the
agents are valid for ten years, and an agent renews its identity every day.

## When it fails

| You see | Cause | Fix |
| --- | --- | --- |
| `port 443 is already in use on this computer` | Another web server runs there. | Stop it, or take another port: `PROBECTL_HTTPS_PORT=8443 ./server.sh`. The address then ends with `:8443` |
| `… is not for probectl.example.com. It is for DNS:…` | The certificate carries other names. | Answer the first question with a name from the certificate, or have one issued for the name |
| `KEY does not belong to CERT`, with your file names | The two files are from different orders. | Take the key that was made with the request for this certificate |
| `Docker does not answer` | It does not run, or you may not use it. | `sudo systemctl start docker`, or `sudo usermod -aG docker $USER` and sign in again |
| `probectl did not start. Above is what it said last` | A setting is refused; the lines above name it. | `./server.sh setup` for the answers, or the setting named there |
| Signing in ends with an error from your sign-in service | The redirect address there differs. | It has to be exactly `https://probectl.example.com/auth/callback`, with your name |
| After signing in, the console is empty | A new person has no role. | An administrator gives them one: **Admin & Settings → People & roles** |

## What it does not do

One server is one point of failure: while it is off, agents keep their measurements and deliver them when it is back,
and nobody is alerted. For a control plane that survives the loss of a machine, use Kubernetes ([High availability](ha.md)).
It is for one organization, your own.
[Capacity](capacity.md) says how much one server carries.
