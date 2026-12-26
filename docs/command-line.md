# Use probectl from your own computer

> - **Kind:** How-to
> - **What it is:** The steps that put the command line of probectl on your computer, connect it to your server, and get its first answers. The same token then serves [Terraform](glossary.md#terraform), `curl` and a pipeline.
> - **Why it exists:** Whatever the console shows and does, a script can read and do too. A list of failing tests in a chat, a check before a release, or two hundred tests from one file are quicker there than by hand.
> - **Use it when:** You want to ask probectl from a terminal or a script, or keep your tests as code.
> - **Read before:** Nothing but a running [control plane](glossary.md#control-plane), such as [the server install](server-install.md) or [the trial](getting-started.md).
> - **Read after:** [IaC & GitOps](iac-gitops.md), for tests, rules and channels as code, and [Verify artifacts](ops/verify-artifacts.md), for the signature of what you download.

## 1. Get the program

On Linux or a Mac:

```bash
version=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/ctlplne/probectl/releases/latest | sed 's|.*/v||')
platform=$(uname -s | tr A-Z a-z)_$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
curl -fL -o probectl "https://github.com/ctlplne/probectl/releases/download/v$version/probectl_v${version}_$platform"
chmod 755 probectl && sudo mv probectl /usr/local/bin/
probectl version
```

For Windows, download `probectl_v…_windows_amd64.exe` from [the newest release](https://github.com/ctlplne/probectl/releases/latest) and call it `probectl.exe`. The files for a Mac and for Windows exist from v0.7.16 on. Each file has a signature beside it: [Verify artifacts](ops/verify-artifacts.md#verify-a-download-by-hand) shows how to check it before you run the program.

On a server that `./server.sh` set up you need none of this. `./server.sh cli` is the same program, already connected.

## 2. Give it a token

Open **Admin & Settings → Identity & access → [API](glossary.md#api) tokens** and press **Create a token**. Choose what it is for:

| Choice | What the token may do |
| --- | --- |
| **A script that only reads** | Read what you may read, and change nothing |
| **Terraform, or a script that changes tests and alerts** | Read and change tests, their tags and [alert](glossary.md#alert) rules, and read agents and [incidents](glossary.md#incident). Tick **Its tests may ask addresses inside your network** if they do |
| **Something else: I choose its rights** | Exactly what you tick. A refusal names the right that is missing, such as `missing permission: tags.write` |
| **Everything I may do** | All that you may do. Use it for a moment, not for a pipeline |

The token is shown once. It never has more rights than the person who made it, and **Revoke** ends it at once.

```bash
export PROBECTL_API_URL=https://probectl.example.com
export PROBECTL_API_TOKEN=…        # from the dialog
export PROBECTL_CA_FILE=ca.pem     # only if your own authority signed the server's certificate
```

## 3. Ask it something

```bash
probectl test list                                   # with the state of each test, and why it fails
probectl incident list                               # what is open, and what was
probectl result latest                               # the newest answer of every agent
probectl ai ask "Why was the shop slow today?"       # an answer in words, with its sources
probectl --json test list | jq '.[] | select(.health.state != "passing") | .name'
```

`--json` before the command passes on all that the server says, also fields that this version does not know. A list is read to its last page. Without it you get a table for people, which may look different in the next release.

What the program has no command for, it can still ask: `probectl api GET '/v1/tests?tag=region:north'`. The addresses and fields are in `/openapi.json` on your server.

## 4. Change something

```bash
probectl test create --name "Shop" --type http --target https://shop.example.com/
probectl test update ID --interval 30                # nothing else of the test changes
probectl test update ID --enabled=false
probectl test tag ID region=north                    # kind= would take the tag "kind" off
```

An edit names what it changes. A field that you leave out stays as it is, and so do the channels of a rule.

## 5. A check before a release

Give the tests of a release a tag, and let the pipeline wait for them. This ends with 1 if one of them fails, and with 2 if nobody can tell:

```bash
#!/bin/bash
# release-gate.sh TAG: do the tests with this tag pass, on runs that are newer than now?
set -euo pipefail
since=$(date -u +%FT%TZ); deadline=$((SECONDS + 240))
while :; do
  state=$(probectl --json api GET "/v1/tests?tag=$1" | jq -r --arg since "$since" '
    [.items[] | {name, state: (if (.health.last_run_at // "") > $since then .health.state else "no_data" end)}]
    | if length == 0 or any(.state == "no_data") then "wait"
      elif any(.state == "failing") then "failing: " + ([.[] | select(.state == "failing") | .name] | join(", "))
      else "good" end')
  case "$state" in
    good) echo "all tests with $1 pass"; exit 0 ;;
    failing*) echo "$state"; exit 1 ;;
  esac
  [ $SECONDS -lt $deadline ] || { echo "no fresh result of every test with $1"; exit 2; }
  sleep 10
done
```

`no_data` means that no agent measures the test now. Never take it for good.

## If something goes wrong

| What you see | Why, and what to do |
| --- | --- |
| `x509: certificate signed by unknown authority` | Your own authority signed the server's certificate. Set `PROBECTL_CA_FILE` to its file. There is no switch that turns the check off |
| `missing permission: …` | The token has no such right. Make one with it, under **Something else: I choose its rights** |
| `setting allow_private_targets requires permission: test.allow_private` | The test asks an address inside your network. Tick that in the dialog of the token |
| `authentication required` | The token has expired or was revoked, or `PROBECTL_API_TOKEN` is empty |
