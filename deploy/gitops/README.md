# deploy/gitops/

GitOps manifests for reconciling probectl from Git. **GitOps** inverts
deployment: instead of you pushing changes *to* the cluster, a controller
running *inside* the cluster continuously pulls the desired state from Git and
**reconciles** — compares what's running against what's declared and corrects
the difference. Git becomes the only control surface: the deploy is a commit,
the audit trail is the history, and a rollback is a revert. The controller is
a thermostat — Git sets the temperature, the controller never stops nudging
the room toward it, and someone opening a window (an out-of-band `kubectl`
edit) simply gets corrected. The hardened Helm chart
(`deploy/helm/probectl`) is the unit of deployment; these manifests wire it into
ArgoCD or Flux (the two mainstream reconciler controllers — pick whichever
your platform already runs) so a `git push` is the only deploy action — no
`kubectl apply`,
`helm install`, or click-ops.

```text
deploy/gitops/
├── argocd/application.yaml                 # ArgoCD Application
├── argocd/applicationset-multiregion.yaml  # exact two-region fleet template
├── argocd/argocd-cm-kyverno-health.yaml    # health checks for the agent chart's Kyverno policies
└── flux/{ocirepository,helmrelease}.yaml    # Flux signed OCI source + HelmRelease
```

These manifests are structurally validated in CI (`make gitops-gate`, run by the
`helm-gate` job), so a broken reference manifest fails the build. The deep dive —
how Terraform, GitOps, and the chart hardening fit together — is
[`docs/iac-gitops.md`](../../docs/iac-gitops.md).

## Config-as-code

The declarative probectl config IS the Helm values: `control.*`, `oidc.*`,
`database.url`, and `control.extraEnv` map to `PROBECTL_*` env via the chart's
ConfigMap; the size profiles (`values-{small,medium,large}.yaml`) and
`values-multitenant.yaml` are the reference overlays. Put your chosen overlay in
Git, point Argo/Flux at it, and the cluster converges.

```mermaid
flowchart LR
  G[Git: values overlay] --> A[ArgoCD / Flux]
  A -- reconcile --> H[Helm chart render]
  H --> K[Kubernetes: Deployment + NetworkPolicy + PDB + HPA]
```

## Secrets (never in Git)

GitOps has one sharp edge: if Git describes everything, the naive version puts
credentials in Git too. These manifests don't — they reference
`secrets.existingSecret` rather than inlining the envelope key /
session-HMAC key / DB DSN / OIDC secret. Manage that Secret with **Sealed Secrets** (the
secret is encrypted to a key only the in-cluster controller holds, so the
*ciphertext* may safely live in Git) or the
**External Secrets Operator** (which syncs secrets out of Vault / a cloud KMS
into cluster Secrets at runtime), so no plaintext
credential is ever committed. The chart refuses to render without an envelope
key and a session-HMAC key (no default credentials), and is HTTPS-by-default.

## ArgoCD

These examples require Argo CD 3.1 or later for its native OCI chart source.
Both pin the published v0.7.10 chart **digest**. Before changing it, verify the
new digest and exact release signer with the OCI-chart command in
[`docs/ops/verify-artifacts.md`](../../docs/ops/verify-artifacts.md#helm-charts),
then update both Argo sources and the Flux source together. Argo CD does not
verify cosign signatures inline; the digest keeps the approved chart bytes
stable through later reconciles.

```bash
kubectl apply -f deploy/gitops/argocd/application.yaml
```

Edit `valueFiles` (the size profile), `ingress.host`,
`secrets.existingSecret`, and `image.digest`. Replace the deliberately invalid
digest placeholder with the signed release or approved-mirror digest before
syncing. `syncPolicy.automated` with `prune`
(delete cluster objects whose manifests left Git) +
`selfHeal` (revert out-of-band edits) makes the cluster self-correcting;
`CreateNamespace=true` and
`ServerSideApply=true` are set.

For the selected two-region reference, use
`argocd/applicationset-multiregion.yaml`. Its list generator creates exactly one
application per approved region with `values-multiregion.yaml`, synchronous
metadata replication declarations, RPO `0`, and RTO `60`. Replace both cluster
API placeholders, hosts, Secret names, and signed image digest. The pre-created
`probectl-secrets` in each region must contain the same
stable TLS writer DSN and that region's TLS read-replica DSN. No DSN or key is
stored in the ApplicationSet.

## Flux

```bash
kubectl apply -f deploy/gitops/flux/ocirepository.yaml
kubectl apply -f deploy/gitops/flux/helmrelease.yaml
```

Pin the OCIRepository `ref.digest` to the selected chart's published digest
receipt and update `probectl.io/chart-release` plus the exact-tag `verify`
subject together (Flux verifies that chart's keyless cosign signature before
reconciling). The sample pins v0.7.10's published chart digest. Edit
the HelmRelease `values`, including replacing the deliberately invalid
`image.digest` placeholder with the signed release or approved-mirror digest
(or use `valuesFrom` with a ConfigMap holding a full size profile).
`install.createNamespace` and the upgrade/install `remediation.retries` give
automatic rollback on a failed reconcile.

## Stand-up

A clean stand-up is: pre-create the `probectl-secrets` Secret → apply the GitOps
manifest → the controller renders the chart and applies the namespace,
Deployment, Service, hardened ingress, NetworkPolicy/PDB/HPA, and the migrations
init-container. Rolling upgrades and rollback are then driven by the same Git
source — change the chart version or values in Git and the controller reconciles.

A converged sync is a running control plane, not yet a useful one — data appears
once agents are deployed and reporting. Continue with
[`docs/getting-started.md`](../../docs/getting-started.md) and
[`docs/deploying-agents.md`](../../docs/deploying-agents.md).

## Argo CD health checks for the agent chart's Kyverno policies

The `probectl-agent` chart's image-integrity `ImageValidatingPolicy` must be
enforcing **before** the agent DaemonSet's first pod is admitted. Under Argo CD
that means `admission.imageIntegrity.readinessGate=external`, with the policy
in sync-wave `-1`, plus a health check, so the next wave waits. Without one,
Argo CD treats the custom resource as Healthy as soon as it exists.
`argocd/argocd-cm-kyverno-health.yaml` is a merge patch for `argocd-cm` that
adds Lua health checks for `policies.kyverno.io/ImageValidatingPolicy` and
`ValidatingPolicy`. Each is Healthy only when Kyverno reports
`status.conditionStatus.ready: true` and a `True` `WebhookConfigured` condition
(the policy is registered in Kyverno's admission webhook), and Progressing
otherwise:

```bash
kubectl -n argocd patch configmap argocd-cm --type merge \
  --patch-file deploy/gitops/argocd/argocd-cm-kyverno-health.yaml
```

`make gitops-gate` checks that both checks exist and keep that rule, and its
SELFTEST plants weakened copies to prove the check catches them. Details:
[`docs/ops/image-admission.md` → Image-integrity admission](../../docs/ops/image-admission.md#image-integrity-admission-kubernetes).
