# Admit only signed, digest-pinned images on Kubernetes

> - **Kind:** How-to
> - **What it is:** The procedure that makes a [Kubernetes](../glossary.md#kubernetes) cluster admit the privileged probectl [eBPF](../glossary.md#ebpf) agent only when its container image is pinned by digest and carries the release signature, using the Kyverno policy (Kyverno is an admission controller add-on for Kubernetes) that the agent [Helm](../glossary.md#helm) chart renders.
> - **Why it exists:** The eBPF agent runs with elevated kernel privileges on every node. A chart-side check at install time cannot stop a retagged image, a registry mirror that serves different bytes, or a pod created outside the chart. A policy inside the cluster checks the image again every time a pod is created.
> - **Use it when:** You install or upgrade the agent chart, point it at a mirrored registry, deploy it with a GitOps tool, or need to know what the admission policy refuses.
> - **Read before:** [Verifying release artifacts](verify-artifacts.md), for the by-hand `cosign verify` of an image and the signer identity this page enforces.
> - **Read after:** [Deploying agents](../deploying-agents.md), for the rest of the agent chart's values, and [Fleet rollout](fleet-rollout.md), to advance the pinned digest in waves.

An admission controller is the part of Kubernetes that can say no to an
object before the cluster stores it. Think of a bouncer at a door who holds a
list: only this exact photo, signed by this exact issuer, gets in. Kyverno is
the bouncer here. The chart writes the list.

## Image-integrity admission (Kubernetes)

### What probectl ships

Two locks sit on the privileged agent image. Only the second one needs
Kyverno.

| Lock | Where it runs | What it does | Defined in |
| --- | --- | --- | --- |
| Digest pin at render time | `helm install` / `helm template` | Refuses a chart `image.tag` that does not end in `@sha256:<64 hex>`, unless you set `image.allowTagOnly=true` as an explicit [break-glass](../glossary.md#break-glass). | [`daemonset.yaml`](../../deploy/helm/probectl-agent/templates/daemonset.yaml) line 9 and [`values.schema.json`](../../deploy/helm/probectl-agent/values.schema.json) |
| Signature check at admission time | Inside the cluster, per pod | A Kyverno `ImageValidatingPolicy` named `probectl-agent-image-integrity` refuses a pod whose image has no digest or no valid [cosign](../glossary.md#sigstore) signature. | [`image-integrity-policy.yaml`](../../deploy/helm/probectl-agent/templates/image-integrity-policy.yaml) |

The chart renders the policy by default. Two other files carry the same
policy:

- [`deploy/admission/probectl-agent-image-integrity.kyverno.yaml`](../../deploy/admission/probectl-agent-image-integrity.kyverno.yaml)
  is a static copy for clusters that manage admission policy apart from
  workload charts. Its spec equals the chart's default render, and
  [`scripts/check_agent_chart.sh`](../../scripts/check_agent_chart.sh) fails
  when the two drift. It only matches `ghcr.io/ctlplne/probectl-ebpf-agent*`
  and `*/ctlplne/probectl-ebpf-agent*`. An image it does not match is not
  verified at all, so for a mirror with a different path, render the policy from
  the chart instead.
- The control-plane chart [`deploy/helm/probectl`](../../deploy/helm/probectl)
  has a digest lock but ships no admission policy. Searching `deploy/` for
  `kyverno`, `ClusterImagePolicy` and `verifyImages` finds policy objects only
  for the agent chart. The one mention of a policy-controller is a comment in
  [`application.yaml`](../../deploy/gitops/argocd/application.yaml) that tells
  you to write your own rule. Its `image.digest` is checked in three places. The
  schema base pattern `^(|sha256:[0-9a-f]{64})$` allows an empty value. A
  top-level `allOf` rule tightens it to `^sha256:[0-9a-f]{64}$` for every profile
  except the regulated one (RTO-14). The `probectl.image` helper in `_helpers.tpl`
  then refuses a missing or malformed digest at render in every profile,
  including the regulated one. The [BGP](../glossary.md#bgp) (Border Gateway Protocol) analyzer sidecar needs a digest when you
  enable it: its template `required`s `bgpAnalyzer.image.digest`, and the schema
  accepts an empty value or a `sha256:` digest. To enforce the signature on
  those images in the cluster, write your own Kyverno or Sigstore
  policy-controller rule with the signer identity below.

### Who signs the images

The `images` job in
[`release.yml`](../../.github/workflows/release.yml) signs the immutable
multi-arch digest of every image it builds, `probectl-ebpf-agent` included,
with `cosign sign --yes` and no private key. [Sigstore](../glossary.md#sigstore)
keyless signing binds the signature to the workflow's GitHub OpenID Connect
([OIDC](../glossary.md#sso)) identity. The job then verifies its own signature with
`cosign verify`, pinning:

| Field | Value |
| --- | --- |
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Certificate identity (regular expression) | `^https://github.com/<repository>/\.github/workflows/release\.yml@refs/tags/` |

The policy's default attestor pins the same two values and checks the signature against the Rekor transparency log (Sigstore's public signature log) at `admission.imageIntegrity.rekorURL`:
`admission.imageIntegrity.issuer`, and `admission.imageIntegrity.subjectRegExp`
set to `^https://github.com/ctlplne/probectl/\.github/workflows/release\.yml@refs/tags/.*`.
A signature from any other workflow, branch or repository does not match.
[Verifying release artifacts](verify-artifacts.md) shows the same check by
hand and what the identity pin proves.

### What the policy enforces

The policy applies to every Pod. Kyverno's autogeneration extends it to the
templates of DaemonSets, Deployments, Jobs and CronJobs *(per the comment in the
[static manifest](../../deploy/admission/probectl-agent-image-integrity.kyverno.yaml);
the policy's own match rule names only `pods`, and the smoke test below
exercises the [DaemonSet](../glossary.md#daemonset) path)*. It only looks at images that match
`<image.repository>*` or one of
`admission.imageIntegrity.additionalImageReferences`. Each pattern is compared
with the raw image string and with its Docker-normalized form (`ctlplne/x`
normalizes to `docker.io/ctlplne/x`). It checks every container,
initContainer and ephemeral container of a matching pod.

| Pod image | Result |
| --- | --- |
| `<repo>:<tag>@sha256:<digest>`, and the digest carries a signature from the attestor | Admitted. |
| A digest with no signature | Denied. The message is `probectl agent image signature not verified by the configured attestor (SUPPLY-001):` followed by the image. |
| A digest signed by another key or identity | Denied with the same message. Kyverno does not tell the two cases apart. |
| A tag with no digest | Denied. The message contains `does not have a digest`. |
| Any of the above while Kyverno cannot answer | Denied, because `failurePolicy` is `Fail`. |
| An image that matches none of the patterns | Not checked. The policy admits it. |

Three settings in the policy template decide how hard it refuses:

- `admission.imageIntegrity.failureAction: Enforce` (the chart default in `values.yaml`) renders
  `validationActions: [Deny]`. `Audit` renders `[Audit]`, which reports and
  admits. The chart accepts `Audit` only when `admission.imageIntegrity.acceptedRisk`
  holds a note naming the replacement control. It also refuses
  `enabled=false` without that note.
- `failurePolicy: Fail` is not configurable. A Kyverno that is hung, crashed or
  partitioned makes the Kubernetes [API](../glossary.md#api) (application programming interface) server refuse the pod, even a correctly signed one.
- `validationConfigurations` sets `required: true` (a signature must have
  passed), `verifyDigest: true` (a tag-only reference is refused) and
  `mutateDigest: false` (the policy never rewrites a tag into a digest).

The chart also refuses `image.allowTagOnly=true` while the policy is on,
because `verifyDigest` would reject the pod. Turn the policy off with a note
first.

## Install in two steps

The agent chart cannot install in one step. Helm creates object kinds it does
not know, such as `ImageValidatingPolicy`, after the DaemonSet, and it never
waits for Kyverno to load a policy. A one-step install would admit the first
agent pods before their verifier exists. Helm hooks do not fix this. Helm
deletes and re-creates a hook object on every upgrade, which opens a window
with no enforcing policy, and it does not wait for a hook policy to become
ready.

So you apply the policy first. The chart then checks that the policy is live
before it creates the DaemonSet.

Before you start, you need Kyverno 1.17 or later in the cluster. The policy is
`policies.kyverno.io/v1`. The chart refuses to render when the cluster serves
`kyverno.io/v1` `ClusterPolicy` but not `policies.kyverno.io/v1`
`ImageValidatingPolicy`, instead of rendering a kind nothing enforces. You also
need the digest of a signed release image, from the
[verification steps](verify-artifacts.md).

This example uses one release, `probectl-agent`, in the namespace `probectl`.
Write the values file from
[Deploying agents](../deploying-agents.md#the-helm-daemonset). The
`image.tag` must carry version and digest together (`0.7.7@sha256:<digest>`).

1. Render only the policy and apply it with server-side apply. The command
   renders the policy from the same values the release will use:

   ```sh
   helm template probectl-agent deploy/helm/probectl-agent -n probectl \
     -f agent-values.yaml --show-only templates/image-integrity-policy.yaml \
     | kubectl apply --server-side --force-conflicts --field-manager=helm -f -
   ```

   The rendered object carries `meta.helm.sh/release-name` and
   `meta.helm.sh/release-namespace` annotations, so the release adopts it in
   place at step 3 and Helm never deletes and re-creates it. It also carries a
   `probectl.dev/policy-sha256` annotation, the [SHA-256](../glossary.md#sha-256)
   of the rendered policy spec. For the default repository the annotation line
   reads:

   ```text
   probectl.dev/policy-sha256: "e9b40fd598fe743b0171a6fc1164210454b0126acb643028a377fcb95c0131d8"
   ```

   The default attestor renders as:

   ```yaml
   attestors:
     - name: probectl
       cosign:
         keyless:
           identities:
             - issuer: "https://token.actions.githubusercontent.com"
               subjectRegExp: "^https://github.com/ctlplne/probectl/\\.github/workflows/release\\.yml@refs/tags/.*"
         ctlog:
           url: "https://rekor.sigstore.dev"
   ```

   Both blocks are real output of `helm template` at this commit, with a
   dummy digest in the tag.

2. Wait until Kyverno reports the policy ready:

   ```sh
   kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true \
     imagevalidatingpolicy/probectl-agent-image-integrity --timeout=2m
   ```

3. Install the release:

   ```sh
   helm install probectl-agent deploy/helm/probectl-agent -n probectl -f agent-values.yaml
   ```

What happens inside step 3 is the **readiness gate**
(`admission.imageIntegrity.readinessGate: lookup`, the default). On a real
install or upgrade against a cluster that serves `policies.kyverno.io/v1`, the
chart template calls the Kubernetes API with Helm's `lookup` function and
refuses to render unless all of these hold:

1. the policy exists;
2. its `probectl.dev/policy-sha256` annotation equals the hash of the policy
   this release renders;
3. Kyverno reports `status.conditionStatus.ready` as `true` and a
   `WebhookConfigured` condition that is `True`;
4. Kyverno's `kyverno-resource-validating-webhook-cfg` has a webhook with
   `failurePolicy: Fail` whose path names this policy
   (`/ivpol/validate/<policy>`).

`helm template` and client-side dry runs do not advertise the Kyverno API, so
offline rendering is not affected. When a check fails, the install stops with
a message that names the problem and repeats the step 1 and step 2 commands.

If you skip step 1, the real message starts with
`image-integrity ImageValidatingPolicy probectl-agent-image-integrity is not in the cluster, so the agent's first pods would be admitted unverified`
*(read from the template; running it needs a live cluster)*.

**What you should see.** `helm install` finishes and the DaemonSet's pods
start. If a pod's image fails verification, the API server refuses the pod with
the policy's message from the table above.

To see the digest lock without a cluster, render a tag with no digest. This is
the real output at this commit:

```sh
helm template probectl-agent deploy/helm/probectl-agent -n probectl \
  --set tenantID=11111111-1111-4111-8111-111111111111 --set agentID=collector-example \
  --set 'bus.brokers={kafka.example:9093}' --set bus.tls.existingSecret=probectl-bus-tls \
  --set image.tag=0.7.7
```

```text
Error: values don't meet the specifications of the schema(s) in the following chart(s):
probectl-agent:
- at '/image': 'allOf' failed
  - at '/image/tag': '0.7.7' does not match pattern '@sha256:[A-Fa-f0-9]{64}$'
```

The control-plane chart refuses a malformed digest the same way. Rendering it
with `--set image.digest=sha256:abc` printed
`at '/image/digest': 'sha256:abc' does not match pattern '^(|sha256:[0-9a-f]{64})$'`
among its errors.

### Upgrade

Re-run steps 1 and 2 before any `helm upgrade` that changes the policy. A
change to `image.repository`, `additionalImageReferences`, the attestor
(`issuer`, `subjectRegExp`, `publicKey`, `rekorURL`, `ignoreTlog`) or
`failureAction` changes the rendered spec and so its hash. The gate then
refuses the upgrade until the new policy is live, and `NOTES.txt` prints the
commands. An upgrade that changes only `image.tag` leaves the spec, and its
hash, unchanged, so you skip steps 1 and 2.

If you upgrade from a chart version that rendered the old `kyverno.io/v1`
`ClusterPolicy`, run step 1 as usual. The new `ImageValidatingPolicy` has a
different kind and the same name, so both policies verify until `helm upgrade`
removes the `ClusterPolicy` the release no longer renders *(unverified: this
follows from Helm's removal of objects a release stops rendering; no test
covers it)*.

## Mirrored and air-gapped registries

The policy derives the verified reference from `image.repository`. Pointing the
chart at your mirror also points the policy at it, so a mirror (your own copy of the registry) cannot bypass
the check by using a different path. The chart enforces one rule on the
repository: it must name its registry host, as in
`registry.corp.example:5443/mirror/probectl-ebpf-agent`. A bare
`mirror/probectl-ebpf-agent` normalizes to `docker.io/...`, which the derived
pattern would never match, so the template refuses it. The template also
refuses uppercase, tags, digests and wildcards in the repository.

Pick one of two attestors for the mirror:

- **The mirror keeps the upstream signatures.** Copy them with `cosign copy`
  (`cosign copy ghcr.io/ctlplne/probectl-ebpf-agent@sha256:<digest> <mirror>/probectl-ebpf-agent@sha256:<digest>`;
  cosign's own tooling, which this repository does not run or test, *(unverified here)*).
  Nothing else changes, and the cluster must reach Rekor
  (`admission.imageIntegrity.rekorURL`).
- **The mirror re-signs after verifying upstream, or cannot reach Rekor.** Give
  the chart the mirror's cosign public key. A key attestor replaces the keyless
  one.

```yaml
image:
  repository: registry.corp.example:5443/mirror/probectl-ebpf-agent
  tag: "0.7.7@sha256:<digest>"
admission:
  imageIntegrity:
    publicKey: |            # or: --set-file admission.imageIntegrity.publicKey=mirror-cosign.pub
      -----BEGIN PUBLIC KEY-----
      ...
      -----END PUBLIC KEY-----
    ignoreTlog: true        # only for a signer that cannot upload to a transparency log
```

The template refuses a `publicKey` that lacks `-----BEGIN PUBLIC KEY-----`, so a
private key never reaches the cluster through this field. It refuses
`ignoreTlog` without `publicKey`, because a keyless signature can only be
verified through the transparency log. With `ignoreTlog: true` the policy still
verifies the signature against the key. It skips the transparency-log lookup and the signed certificate timestamp (SCT) check: the policy renders both `insecureIgnoreTlog: true` and `insecureIgnoreSCT: true`. This is
the configuration the smoke test below uses, since it signs with a run-time key
pair.

## GitOps

GitOps means a tool applies the cluster's state from files in Git. Argo CD (a GitOps controller for Kubernetes) renders the chart offline but advertises the cluster's API versions,
so the `lookup` gate cannot see the live policy. Set
`admission.imageIntegrity.readinessGate=external` and name the mechanism that
orders the policy in `admission.imageIntegrity.externalOrdering`. The template
refuses `external` with an empty `externalOrdering`.

The rendered policy carries `argocd.argoproj.io/sync-wave: "-1"`, so Argo CD
applies it before the DaemonSet's wave. Argo CD also needs a health check for
the policy kind. Without one it calls the policy Healthy the moment it exists
and the DaemonSet's wave goes ahead.
[`argocd-cm-kyverno-health.yaml`](../../deploy/gitops/argocd/argocd-cm-kyverno-health.yaml)
ships the checks for `policies.kyverno.io/ImageValidatingPolicy` and the
capability-posture `ValidatingPolicy`. Each reports Healthy only when Kyverno
reports `status.conditionStatus.ready: true` and a `WebhookConfigured`
condition that is `True`. Anything else is Progressing, so the wave waits.
Merge the file into `argocd-cm`:

```sh
kubectl -n argocd patch configmap argocd-cm --type merge \
  --patch-file deploy/gitops/argocd/argocd-cm-kyverno-health.yaml
```

With the argo-cd Helm chart, put the same two keys under `configs.cm`.
[`TestArgoCDHealthChecksGateTheAgentPolicyWave`](../../internal/ebpf/argocd_health_deploy_contract_test.go)
pins the rule, and the [GitOps README](../../deploy/gitops/README.md) has the
rest of the GitOps layout.

A health check sees only its own object. It cannot notice Kyverno being scaled
to zero later, because the status keeps its last value. The check in the next
section covers that case.

For Flux (another GitOps controller), the comment in
[`values.yaml`](../../deploy/helm/probectl-agent/values.yaml) names the pattern:
`dependsOn` plus health checks. The repository ships no Flux example for the
agent chart.

## Keep checking after the rollout

When Kyverno's admission controller is scaled to zero, Kyverno deletes its own
resource webhooks, while the policy still reads ready. Nothing is verified from
then on. The chart refuses to roll out in that state (gate item 4 above) and
checks for it between rollouts.

**The admission-check CronJob** (a Kubernetes object that runs a Job on a schedule) (`admission.imageIntegrity.webhookCheck`; the schedule is the chart default in [`values.yaml`](../../deploy/helm/probectl-agent/values.yaml)) runs `probectl-ebpf-agent admission-check` from the
agent image itself. It is the same signed, digest-pinned image, so the policy
verifies the check and no other image is pulled. The command reads the
`ImageValidatingPolicy` and Kyverno's
`kyverno-resource-validating-webhook-cfg`, and exits with an error when:

- the policy is missing;
- it is not the policy this release renders (`--policy-sha256` differs);
- it is not ready;
- no `failurePolicy: Fail` webhook serves it;
- the state cannot be read (API error, role-based access control ([RBAC](../glossary.md#rbac-and-abac)) removed).

A failure leaves a failed Job (the CronJob keeps the last three) and one
`ERROR` log line that names every problem. The success line is
`kyverno admission check ok`.

```sh
kubectl -n probectl get jobs -l app.kubernetes.io/component=admission-check
kubectl -n probectl logs job/<failed-job>
```

Alert on it with kube-state-metrics (a [Prometheus](../glossary.md#prometheus) exporter that publishes Kubernetes object state as metrics):

```text
kube_job_status_failed{namespace="probectl", job_name=~"probectl-agent-probectl-agent-admission-check-.*"} > 0
```

The Job name is `<release>-probectl-agent-admission-check-<timestamp>`, so
change the pattern when your release has another name.

The check is **observe-only**. Its ClusterRole (a cluster-wide set of RBAC permissions) grants `get` on exactly two
named objects, the policy and the Kyverno webhook configuration. Its pod does
not automount a token. It uses a projected token that expires after 10
minutes, and runs as a non-root user with a read-only root filesystem. It never repairs anything. Restoring Kyverno stays a human decision.
[`TestAgentAdmissionCheckCronJobIsObserveOnly`](../../internal/ebpf/admission_check_deploy_contract_test.go)
pins each of those properties.

The smoke test shows why this matters: scaling Kyverno to zero removes the
webhook (leg W1).

## When it refuses

| You see | Cause | Fix |
| --- | --- | --- |
| `privileged eBPF agent image must be digest-pinned` (or the schema error above) | `image.tag` has no `@sha256:` suffix | Set `image.tag` to `<version>@sha256:<digest>`. |
| `image-integrity ImageValidatingPolicy ... is not in the cluster` | You skipped step 1 | Run steps 1 and 2. |
| `... is not the policy this release renders (policy-sha256 ...)` | The live policy is from other values | Re-run step 1 with the values you will install. |
| `... is not Ready in Kyverno yet` | Kyverno has not loaded the policy | Wait; step 2 waits for you. |
| `Kyverno's ValidatingWebhookConfiguration ... has no failurePolicy=Fail webhook serving ImageValidatingPolicy ...` | Kyverno is scaled down or its webhooks are gone | Restore Kyverno, then retry. |
| `this cluster's Kyverno serves kyverno.io/v1 ClusterPolicy but not policies.kyverno.io/v1 ImageValidatingPolicy` | Kyverno older than 1.17 | Upgrade Kyverno. |
| `image.repository ... must be a lowercase repository with an explicit registry host` | Repository has no registry host | Name the host. |
| `admission.imageIntegrity.validationFailureAction was renamed to ... failureAction`, or `imageReferences was removed` | A values file written for an older chart | Rename the key, or move the extra patterns into `additionalImageReferences`. |
| `image.allowTagOnly=true is a tag-only break-glass and conflicts with ...` | Break-glass while the policy is on | Pin a digest, or turn the policy off with `acceptedRisk`. |
| A pod is denied with `image signature not verified by the configured attestor` | Unsigned image, or wrong signer | Verify the digest by hand with [Verifying release artifacts](verify-artifacts.md). |
| A pod is denied with `failed calling webhook` | Kyverno cannot answer | Restore Kyverno. A correctly signed pod is refused too. |

Every message in the first nine rows is a `fail` string in
[`image-integrity-policy.yaml`](../../deploy/helm/probectl-agent/templates/image-integrity-policy.yaml)
or [`daemonset.yaml`](../../deploy/helm/probectl-agent/templates/daemonset.yaml).
The last two rows come from Kyverno and the API server, not from the chart.
The smoke test below asserts them.

## What proves it

| Check | What it covers | Run it |
| --- | --- | --- |
| [`scripts/check_agent_chart.sh`](../../scripts/check_agent_chart.sh) | Renders the chart with `helm template`: the policy is `policies.kyverno.io/v1`, denies, uses `failurePolicy: Fail`, and refuses a repository with no host, a Kyverno that is too old, a missing ready policy, renamed keys, a bad key and `ignoreTlog` without a key. The standalone manifest equals the default render. The admission-check CronJob is read-only. It also plants defects in the templates and expects the gate to catch each one. | `bash scripts/check_agent_chart.sh` (needs Helm; it printed `check_agent_chart OK` at this commit) |
| `internal/ebpf` Go tests | The CronJob template, its role rules and the Argo CD health rule, and the check's logic against a fake API server. | `go test ./internal/ebpf/ -run 'TestAdmissionCheck\|TestAgentAdmissionCheck\|Argo'` (passed at this commit) |
| [`scripts/kyverno_admission_smoke.sh`](../../scripts/kyverno_admission_smoke.sh), continuous integration (CI) job `kyverno-admission` | A real kind cluster with a pinned Kyverno. | Needs docker, kind, kubectl, helm and openssl; not run for this page. |

The smoke script asserts each of these legs, by the leg names in its header:
Kyverno accepts the shipped policies with no deprecation warning (P0); the
chart refuses to install before its policy exists (G0); the two-step install
is admitted (A1); an unsigned digest (D1), a digest signed by another key (D2),
a tag-only reference (D3), an unsigned pod outside the chart (D4) and an
unsigned image in a mirror with a different path (D5) are each denied with the
policy's message; the signed mirror image is admitted (A2); an unsigned image
in the installer initContainer slot is denied (S2); a Kyverno that cannot
answer refuses a signed image (D6); the admission-check CronJob passes while
Kyverno verifies (W0) and fails, naming the missing webhook, after the script
scales Kyverno to zero (W1); the chart then refuses to roll out (G2).

The script signs with a key pair it generates for the run, so it exercises the
`publicKey` plus `ignoreTlog` path. It does not prove that a real keyless
release digest from GHCR is admitted. The script header says that proof waits
on the release packages being publicly readable.
