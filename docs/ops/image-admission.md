# Image-integrity admission on Kubernetes

## Image-integrity admission (Kubernetes)

The eBPF agent is privileged, so the agent chart does not stop at pinning a
digest: it renders a Kyverno `ImageValidatingPolicy`,
`probectl-agent-image-integrity`, that checks the image again at admission time,
in the cluster, every time a pod is created (RTO-12). Kyverno 1.17 or later must
already be installed: the policy is `policies.kyverno.io/v1`, which Kyverno
serves from 1.17, and Kyverno 1.19 deprecates the `kyverno.io/v1`
`ClusterPolicy` (`verifyImages`) form the chart used to render. Against an
older Kyverno the chart refuses to install rather than render a kind nothing
enforces. In ELI5 terms: the chart writes down which photo is allowed in, and a
bouncer (Kyverno) checks every pod's photo against it at the door.

**What it enforces.** For every Pod in every namespace Kyverno watches (and,
through Kyverno's autogen rules, every DaemonSet, Deployment, Job, … template)
whose container, initContainer or ephemeral-container image matches
`<image.repository>*`, or one of
`admission.imageIntegrity.additionalImageReferences` (default
`*/ctlplne/probectl-ebpf-agent*`) — each pattern compared with the raw image
string and with its Docker-normalized form (`ctlplne/x` is
`docker.io/ctlplne/x`), as the `ClusterPolicy` did:

- the reference must carry a **digest** — a tag-only reference is refused
  (`does not have a digest`);
- that digest must carry a cosign **signature from the configured attestor** —
  unsigned, or signed by any other key or identity, is refused
  (`image signature not verified by the configured attestor`, naming each
  image; Kyverno's `ImageValidatingPolicy` does not tell the two apart in its
  answer). The default attestor is keyless: the tagged `ctlplne/probectl`
  `release.yml` workflow's GitHub OIDC identity, verified through the Rekor
  transparency log;
- `admission.imageIntegrity.failureAction: Enforce` renders
  `validationActions: [Deny]`. `Audit` reports without blocking and is
  accepted only with an `admission.imageIntegrity.acceptedRisk` note;
- `failurePolicy: Fail`: a Kyverno that cannot answer (hung, crashed,
  partitioned) **refuses** the pod — even a correctly signed one.

**Why two steps.** Helm creates object kinds it does not know (an
`ImageValidatingPolicy`) *after* the DaemonSet and never waits for Kyverno to
load a policy, so a one-step install admits the first agent pods before their
verifier exists. Helm hooks are not the fix: Helm deletes and re-creates a hook
object on every upgrade — a window with no enforcing policy — and does not wait
for a hook policy to become Ready either. So the policy is applied first (step 1
above), and the chart **refuses** to install or upgrade (`readinessGate:
lookup`, the default) unless the exact policy that release renders — matched by
its `probectl.dev/policy-sha256` annotation — is already in the cluster,
Kyverno reports it ready (`status.conditionStatus.ready` and its
`WebhookConfigured` condition), and Kyverno's validating resource webhook
serves that policy (`/ivpol/validate/<policy>`) with `failurePolicy: Fail`. Step 1 is idempotent: re-run it before any upgrade that
changes `image.repository` or the attestor (the chart tells you when it has to).
A plain image-version upgrade does not change the policy.

**Upgrading from a chart that rendered the `ClusterPolicy`.** Run step 1 as
usual: it creates the `ImageValidatingPolicy` beside the old `ClusterPolicy`
(different kinds, same name), so both verify until `helm upgrade` removes the
`ClusterPolicy` the release no longer renders. There is no moment with neither.

**A mirrored or air-gapped registry.** The verified reference is *derived* from
`image.repository`, so pointing the chart at your mirror also points the policy
at it — a mirror can no longer bypass the check by having a different path.
`image.repository` must name its registry host explicitly
(`registry.corp.example:5443/mirror/probectl-ebpf-agent`, not
`mirror/probectl-ebpf-agent`), because the reference a bare path normalizes to
is `docker.io/…`, which the derived pattern would never match. If the mirror keeps the
upstream signatures (copy them with `cosign copy`), nothing else changes.
If it cannot reach Rekor, or re-signs what it mirrors after verifying upstream,
give the chart the mirror's public key instead of the keyless identity:

```yaml
image:
  repository: registry.corp.example:5443/mirror/probectl-ebpf-agent
  tag: "0.7.4@sha256:<digest>"
admission:
  imageIntegrity:
    publicKey: |            # or: --set-file admission.imageIntegrity.publicKey=mirror-cosign.pub
      -----BEGIN PUBLIC KEY-----
      ...
      -----END PUBLIC KEY-----
    ignoreTlog: true        # only for a signer that cannot upload to a transparency log
```

**GitOps.** Argo CD renders offline but advertises the cluster's API versions,
so the lookup gate cannot see the live policy there: set
`admission.imageIntegrity.readinessGate=external` and name the mechanism in
`externalOrdering`. The policy carries `argocd.argoproj.io/sync-wave: "-1"`,
and Argo CD needs a health check for the policy kind, or it calls the policy
Healthy the moment it exists and the DaemonSet's wave goes ahead.
[`deploy/gitops/argocd/argocd-cm-kyverno-health.yaml`](../../deploy/gitops/argocd/argocd-cm-kyverno-health.yaml)
ships one for `policies.kyverno.io/ImageValidatingPolicy` (and the
capability-posture `ValidatingPolicy`). It is Healthy **only** when Kyverno
reports `status.conditionStatus.ready: true` **and** a `WebhookConfigured`
condition that is `True`, meaning Kyverno has registered the policy in its
admission webhook. Anything else is Progressing, so the wave waits. Merge it
into `argocd-cm`:

```sh
kubectl -n argocd patch configmap argocd-cm --type merge \
  --patch-file deploy/gitops/argocd/argocd-cm-kyverno-health.yaml
```

With the argo-cd Helm chart, put the same two keys under `configs.cm`. A health
check sees only its own object, so it cannot notice Kyverno being scaled to
zero later: the status keeps its last value. The admission-check CronJob below
covers that. Flux's helm-controller performs
a real install, so the default gate works once the policy is applied first
(a separate Kustomization the HelmRelease `dependsOn`, with a health check).

**Know your Kyverno.** When its admission controller is scaled to zero, Kyverno
can remove its resource webhooks while the policy still reads `Ready`. Image
verification stops when the webhook is gone. The chart refuses to roll out in
that state and checks for it between rollouts.

- **The admission-check CronJob** (`admission.imageIntegrity.webhookCheck`, on
  by default; every 5 minutes) runs `probectl-ebpf-agent admission-check` from
  the agent image itself — the same signed, digest-pinned image, so the policy
  verifies it and no other image is pulled. It reads the
  `ImageValidatingPolicy` and Kyverno's
  `kyverno-resource-validating-webhook-cfg`, and **fails** when the policy is
  missing, is not the one this release renders (`policy-sha256`), is not
  ready, or no `failurePolicy: Fail` webhook serves it. A failure leaves a
  Failed Job (the last three are kept) and one `ERROR` log line naming every
  problem:

  ```sh
  kubectl -n probectl get jobs -l app.kubernetes.io/component=admission-check
  kubectl -n probectl logs job/<failed-job>
  ```

  Alert on it with kube-state-metrics:
  `kube_job_status_failed{namespace="probectl", job_name=~"probectl-agent-probectl-agent-admission-check-.*"} > 0`.
  The check is **observe-only**: its ClusterRole is `get` on exactly those two
  objects, it uses a 10-minute projected token (no automounted one), and it
  never repairs anything — restoring Kyverno stays a human decision. An
  unreadable state (API error, RBAC removed) fails the Job too.
- Run Kyverno with several replicas, so a single eviction does not remove the
  webhooks in the first place.

Kyverno accepts the shipped policies (`ImageValidatingPolicy`,
`ValidatingPolicy`) without a deprecation warning.

**Proof.** `scripts/kyverno_admission_smoke.sh` (CI job `kyverno-admission`)
runs all of this on a real kind cluster with a pinned Kyverno: Kyverno accepts
the shipped policies with no deprecation warning; the chart refuses to install before its policy exists;
the two-step install is admitted; an unsigned digest, a digest signed by another
key, a tag-only reference, an unsigned pod outside the chart, and an unsigned
image in a mirror with a different path are each denied with the policy's
message; the signed mirror image is admitted; a Kyverno that cannot answer
refuses a signed image; the admission-check CronJob passes while Kyverno
verifies and fails, naming the missing resource webhook, after the lab scales
Kyverno to zero and confirms webhook loss. The lab removes any retained resource
webhook after shutdown. The chart refuses to roll out while that webhook is
gone. It signs with a cosign key pair generated for the run (the
`publicKey` + `ignoreTlog` configuration above); admitting a real keyless-signed
release digest pulled from GHCR waits on the release packages being publicly
readable.
