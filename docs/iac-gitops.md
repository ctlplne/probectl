# IaC, GitOps & Helm hardening

> - **Kind:** How-to
> - **What it is:** The steps to keep a probectl deployment, and the resources inside it, in version-controlled files: a [Terraform](glossary.md#terraform) module, Argo CD and Flux manifests (two tools that reconcile a cluster from Git), and a Terraform provider for the [control plane](glossary.md#control-plane)'s [API](glossary.md#api) (application programming interface).
> - **Why it exists:** A deployment that lives in reviewed files can be rebuilt, audited and rolled back. This page shows which file owns which layer, so two tools never fight over one object.
> - **Use it when:** You run probectl on [Kubernetes](glossary.md#kubernetes) and want installs, upgrades and tests described in Git rather than typed by hand.
> - **Read before:** [Install across many sites](ops/install-front-door.md) — the installer that deploys the control plane for you, if you prefer a guided path.
> - **Read after:** [Deploying agents](deploying-agents.md) — a running control plane shows no data until [sensors](glossary.md#sensor) report to it.

## How it works

Infrastructure as code (IaC) means a deployment is a file you review, not a
sequence of commands you remember. GitOps goes one step further: a controller
inside the cluster watches a Git repository and keeps the cluster equal to it.
Git holds the setting, the controller keeps the room at that temperature, and
a hand edit on the live cluster is undone at the next reconcile.

probectl ships four pieces. All of them wrap one [Helm](glossary.md#helm)
chart, so a setting means the same thing whichever door you use.

| Piece | What it manages | Where it lives |
| --- | --- | --- |
| Helm chart | The control plane's Kubernetes objects | [`deploy/helm/probectl`](../deploy/helm/probectl/values.yaml) |
| Terraform module `probectl` | A Secret for the sensitive settings plus one Helm release | [`deploy/terraform/modules/probectl`](../deploy/terraform/modules/probectl/main.tf) |
| Argo CD and Flux manifests | A continuously reconciled Helm release | [`deploy/gitops/`](../deploy/gitops/README.md) |
| Terraform provider and `probectl-resources` module | Resources inside a running control plane: tests, [alert](glossary.md#alert) routes, provider [tenants](glossary.md#tenant) | [`internal/terraformprovider`](../internal/terraformprovider/provider.go), [`deploy/terraform/modules/probectl-resources`](../deploy/terraform/modules/probectl-resources/README.md) |

The first three decide **what runs**. The last decides **what is configured
inside it**. The split matters because the second layer talks to the control
plane's API, which exists only after the first layer has finished.

The chart's values are the configuration. A ConfigMap is a Kubernetes object that holds non-secret settings, and a Secret holds sensitive ones. The `control.*`, `oidc.*` and
`database.url` values, plus `control.extraEnv`, become `PROBECTL_*`
environment variables through the chart's ConfigMap. [Configuration](configuration.md)
lists every key and default. The chart's security defaults, sizing profiles
and gates live in the [chart README](../deploy/helm/README.md#reference-values);
this page does not repeat them.

Pick one owner for the control plane's Helm release. Terraform and Argo CD can
both install it, but not at once. [Hand over from Terraform to Argo CD](#hand-over-from-terraform-to-argo-cd)
says how to switch.

## What you need first

Whichever tool you pick, these must exist before the first apply. The tools
create none of them except where a row says so.

| Item | Why | Created by |
| --- | --- | --- |
| A [Postgres](glossary.md#postgres) database with a [TLS](glossary.md#tls) (Transport Layer Security) connection string, called a DSN (data source name) | The module and the manifests only pass the string on | You. See [Install](install.md) and the [Helm install guide](../deploy/helm/README.md#install-single-tenant--sovereign) for the two logins it needs |
| A 32-byte envelope key and a 32-byte session key | The chart fails to render without both unless `secrets.existingSecret` is set ([`secret.yaml`](../deploy/helm/probectl/templates/secret.yaml)) | You: `openssl rand -base64 32` and `openssl rand -hex 32` (the module's variable descriptions give these commands) |
| A signed image digest, `sha256:` plus 64 lowercase hex characters | The chart requires an immutable control image | You, from the signed release or your approved mirror ([Verify release artifacts](ops/verify-artifacts.md)) |
| A TLS Secret named `probectl-tls` | The ingress and the control listener reuse it | You |
| A backend trust Secret named `probectl-backend-ca` holding `tls.crt`, `tls.key` and `ca.crt` | The ingress controller (the [HTTP](glossary.md#http) entry point into the cluster), ingress-nginx, uses it to authenticate to the control listener and to verify the listener's certificate. It is not the public ingress Secret | You. Terraform and the manifests only reference it |
| The ingress controller's pod [CIDR](glossary.md#prefix) (classless inter-domain routing) range | The chart fails to render with the ingress on and no `control.trustedProxies` ([`configmap.yaml`](../deploy/helm/probectl/templates/configmap.yaml)), so the login throttle trusts the forwarded client address | You supply it. The module takes it as `trusted_proxies` |

## One running example

The example deploys a small probectl at `probectl.example.com` in the
namespace `probectl`, then adds one synthetic test. Every value below comes
from the example root's own
[`terraform.tfvars.example`](../deploy/terraform/examples/kubernetes/terraform.tfvars.example).
Terraform and OpenTofu both read these files.

### Step 1: deploy the control plane with Terraform

```bash
cd deploy/terraform/examples/kubernetes
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars`. Do not commit it: it holds the database string and
both keys. The root calls the module like this
([`main.tf`](../deploy/terraform/examples/kubernetes/main.tf)):

```hcl
module "probectl" {
  source = "../../modules/probectl"

  chart              = "../../../helm/probectl"
  namespace          = "probectl"
  size               = var.size
  ingress_host       = var.ingress_host
  ingress_tls_secret = var.ingress_tls_secret
  trusted_proxies    = var.trusted_proxies
  image_digest       = var.image_digest
  values_files       = [var.egress_values_file]

  database_url     = var.database_url
  envelope_key     = var.envelope_key
  session_hmac_key = var.session_hmac_key
}
```

Then run:

```bash
terraform init
terraform apply
```

**What happens inside.** The module does three things, in this order
([`main.tf`](../deploy/terraform/modules/probectl/main.tf)):

1. It creates the namespace when `create_namespace` is true.
2. It writes a Kubernetes Secret named `<release_name>-secrets` with
   `PROBECTL_ENVELOPE_KEY`, `PROBECTL_SESSION_HMAC_KEY` and
   `PROBECTL_DATABASE_URL`, plus the optional read-replica string and [OIDC](glossary.md#sso) (OpenID Connect)
   client secret.
3. It installs the chart with `secrets.existingSecret` pointing at that
   Secret, waits for the rollout, and rolls back on failure when `atomic` is
   true.

No credential reaches the ConfigMap or the release values. A precondition
stops the apply when no image digest is set.
Create an operator-owned `./private/probectl-egress.yaml` and set
`egress_values_file` to its path before applying. It must contain a non-empty
`networkPolicy.egressTo` list with the deployment's exact peer CIDRs and ports;
see the [Helm install example](../deploy/helm/README.md#install-single-tenant--sovereign).
The two-region example takes a separate egress file for each region.

**What you should see.** The plan shows `kubernetes_namespace`,
`kubernetes_secret` and `helm_release` resources. After the apply, the module
outputs `release_status`, `chart_version`, `app_version`, `namespace`,
`release_name` and `secret_name`. The example root prints `namespace`,
`release` and `app_version`. A successful apply means Kubernetes accepted and
rolled out the release. It does not mean probectl has data.

Terraform records the sensitive inputs in its state file even though it
redacts them from the output. Protect the state backend as you would the
secrets themselves.

### Step 2 (alternative): deploy with Argo CD or Flux

Use this instead of Step 1 when a controller should own the release. Create
the `probectl-secrets` Secret first, through Sealed Secrets or the External
Secrets Operator, so no plaintext credential enters Git. The manifests only
name the Secret. For Argo CD:

```bash
kubectl apply -f deploy/gitops/argocd/application.yaml
```

For Flux:

```bash
kubectl apply -f deploy/gitops/flux/ocirepository.yaml
kubectl apply -f deploy/gitops/flux/helmrelease.yaml
```

Before you apply, replace the values the manifests mark as placeholders. The
digest placeholder is deliberately invalid, so an unedited manifest fails Helm
validation.

| Edit | Argo CD (`application.yaml`) | Flux (`helmrelease.yaml`) |
| --- | --- | --- |
| Image digest | parameter `image.digest` | `values.image.digest` |
| Ingress host and TLS Secret | parameters `ingress.host`, `ingress.tlsSecretName` | `values.ingress.host`, `values.ingress.tlsSecretName` |
| Backend trust Secret and name | parameters `ingress.backendTLS.trustSecret`, `ingress.backendTLS.serverName` | `values.ingress.backendTLS.*` |
| Trusted proxy CIDR | parameter `control.trustedProxies[0]` | `values.control.trustedProxies` |
| Credentials Secret | parameter `secrets.existingSecret` | `values.secrets.existingSecret` |
| Sizing profile | `valueFiles` (`values-medium.yaml` as shipped) | `values` (the manifest sets three replicas and a budget of two; copy a full profile to use another) |

**What happens inside.** All three GitOps sources pin the published v0.7.15 chart
digest. Flux verifies its keyless [cosign](glossary.md#sigstore) signature
against this repository's **exact v0.7.15 release workflow identity** before it reconciles
([`ocirepository.yaml`](../deploy/gitops/flux/ocirepository.yaml)). Argo CD has
no inline chart verification; its native OCI source needs Argo CD 3.1 or
later. Verify the new digest's exact signer with the `cosign verify` command in
[Verify release artifacts](ops/verify-artifacts.md#helm-charts) **before**
approving a chart upgrade. The immutable digest then prevents a moved registry
tag from changing later reconciles. A live Argo CD signature admission gate is
not included in these samples.

Argo CD's `automated` sync deletes cluster objects whose manifests left Git
(`prune`) and re-applies Git over hand edits (`selfHeal`). Flux's `install` and
`upgrade` blocks each retry three times and then remediate
([`helmrelease.yaml`](../deploy/gitops/flux/helmrelease.yaml)).

For two regions, `argocd/applicationset-multiregion.yaml` is an `ApplicationSet`
with one list entry per region (`us-east` and `us-west`), each rendered with
`values-multiregion.yaml` and the region-specific host and Secret names.
[Multi-region](multi-region.md) owns the topology and its recovery targets.
The Terraform equivalent is
[`deploy/terraform/examples/two-region`](../deploy/terraform/examples/two-region/main.tf),
which instantiates the module twice with two provider aliases.

**What you should see.** Check the application in Argo CD, or the `OCIRepository` and `HelmRelease` in Flux, with that controller's own tools. Neither controller runs in this repository, so this page records no controller output.

### Step 3: manage resources inside the running control plane

Once the control plane answers on `https://probectl.example.com`, you can put
tests and alert routes in Terraform too. Two paths exist. They call the same
served `/v1` API.

**The native provider.** `terraform-provider-probectl` is a Go binary built
from [`cmd/terraform-provider-probectl`](../cmd/terraform-provider-probectl/main.go).
It talks only to the `api_url` you give it.

The `source` and `version` below are the ones the repository's own example
uses ([`provider-data-sources`](../deploy/terraform/examples/provider-data-sources/main.tf)).
Nothing in the repository shows the provider published to a registry
*(unverified)*. The repository builds the binary from `cmd/terraform-provider-probectl`,
and the [Terraform README](../deploy/terraform/README.md#native-probectl-provider)
describes installing it from a filesystem mirror or a development override.

```hcl
terraform {
  required_providers {
    probectl = {
      source  = "ctlplne/probectl"
      version = "~> 0.1"
    }
  }
}

provider "probectl" {
  api_url = "https://probectl.example.com"
  tenant  = var.tenant_id
  token   = var.probectl_token
}

resource "probectl_test" "edge_dns" {
  name             = "edge dns"
  type             = "dns"
  target           = "1.1.1.1"
  interval_seconds = 30
  timeout_seconds  = 3
  enabled          = true
  params = {
    qtype = "A"
  }
}
```

Run `terraform init` and `terraform apply` as before. Each resource is a call
to the API: `probectl_test` posts to `/v1/tests`, and reads, updates and
deletes by id ([`provider.go`](../internal/terraformprovider/provider.go)).
**From a test you already have.** In **Targets & Tests**, the menu of a test has
**Copy as code**: the Terraform resource with an `import` block, the API call, or
YAML. The `import` block makes Terraform take over the existing
test instead of making a second one. Values that look secret are left out, with a
comment where they belong. The token for it comes from **Admin → Identity & access
→ API tokens**, for **Terraform, or a script that changes tests and alerts**.

The provider checks that `api_url` is `https`; plain `http` is accepted only
for a loopback host. It sends `Authorization: Bearer <token>` when a token is
set, and sends the `X-Probectl-Tenant` header on every path except those under
`/provider/`, which belong to a separate privilege domain. A missing or
malformed `ca_file` stops the provider during configuration.

**The no-plugin module.** `deploy/terraform/modules/probectl-resources` drives
the `probectl api` command from Terraform's built-in `terraform_data`. Use it
where you cannot install a provider, such as a restricted continuous-integration (CI) runner. For each
entry it runs:

```bash
printf '%s' "$PROBECTL_BODY" | probectl --url "$PROBECTL_API_URL" \
  --tenant "$PROBECTL_TENANT" api POST /v1/tests --body-file -
```

The module gives the CLI its bearer through `PROBECTL_API_TOKEN` and any JSON
body through stdin. Neither appears in the CLI command line. Protect the
Terraform runner's environment, state backend and CI logs as credentials; the
module suppresses API response bodies in provisioner output. The
`terraform-gate` runs a stubbed create/destroy proof for these channels.

It stores the new object's id under `.probectl-state/` next to the module. On
`terraform destroy` it reads that id and runs `api DELETE <path>/<id>`. A
destroy-time provisioner cannot read variables, so export
`PROBECTL_API_TOKEN` in the shell that runs `destroy`, or the delete cannot
authenticate. Keep the `.probectl-state/` directory with the Terraform state.
A resource whose create response has no `id` is skipped on destroy.

**What you should see.** `probectl test list` should show the new test. This page records no live output for that step: the repository has no recorded run against a control plane.

### Step 4: check the manifests offline

The GitOps gate needs no cluster. It parses every file under `deploy/gitops`,
requires an `apiVersion` and `kind` in each document, and checks the Kyverno (a Kubernetes policy engine)
health rules. It requires the Flux digest and exact release signer, plus
matching digest-pinned Argo OCI chart sources. For the multi-region
`ApplicationSet` it also requires
`values-multiregion.yaml` ([`gitopscheck.go`](../scripts/gitopscheck.go)), and it
rejects a file that contains `postgres://`, `PROBECTL_DATABASE_URL`,
`PROBECTL_DATABASE_READ_URL`, `ENVELOPE_KEY` or `SESSION_HMAC_KEY`. Run it from the repository root. This is the real output at this
commit:

```bash
bash scripts/check_gitops_manifests.sh
```

```text
gitops gate: OK (5 document(s) across 5 file(s))
```

## Reference

### Terraform module `probectl`: inputs

Source: [`variables.tf`](../deploy/terraform/modules/probectl/variables.tf).
Requires Terraform at least 1.5, `hashicorp/helm` `~> 2.12` and
`hashicorp/kubernetes` `~> 2.25` ([`versions.tf`](../deploy/terraform/modules/probectl/versions.tf)).

| Variable | Default | Meaning |
| --- | --- | --- |
| `ingress_host` | none, required | External host name for the HTTPS ingress |
| `database_url` | none, required, sensitive | Postgres writer string |
| `database_read_url` | `""` | Optional region-local read-replica string, sent only through the Secret |
| `envelope_key` | none, required, sensitive | Base64 32-byte key-encryption key |
| `session_hmac_key` | none, required, sensitive | Hex 32-byte session key |
| `image_digest` | `""` | `sha256:` plus 64 lowercase hex; the apply stops when it and `image_tag` are both empty |
| `image_tag` | `""` | Deprecated. Accepts only `<version>@sha256:<digest>` and passes on only the digest |
| `image_repository` | `""` | Approved-mirror repository override |
| `size` | `medium` | One of `""`, `small`, `medium`, `large`, `multiregion`. Reads `values-<size>.yaml` from `chart`, so `chart` must be a local path when `size` is set |
| `chart` | `../../helm/probectl` | Local path or repository reference |
| `chart_version` | `""` | Version pin for a repository or OCI chart |
| `release_name` | `probectl` | Helm release name |
| `namespace`, `create_namespace` | `probectl`, `true` | Target namespace and whether the module creates it |
| `ingress_tls_secret` | `probectl-tls` | TLS Secret for the ingress and the control listener |
| `ingress_backend_tls_trust_secret` | `probectl-backend-ca` | Pre-created Secret with `tls.crt`, `tls.key` and `ca.crt` |
| `ingress_backend_tls_server_name` | `""` | Expected certificate name; empty uses `ingress_host` |
| `gateway` | `null` | A Gateway of the Gateway API in place of ingress-nginx ([Behind a Gateway](../deploy/helm/README.md#behind-a-gateway-gateway-api)) |
| `trusted_proxies` | `[]` | CIDRs for `control.trustedProxies`; the chart needs it when the ingress is on |
| `oidc_issuer`, `oidc_client_id`, `oidc_client_secret`, `oidc_redirect_url` | `""` | Single sign-on settings. The secret goes to the Secret, the rest to chart values |
| `values_files` | `[]` | Extra values files applied after the size file; supply an operator-owned control egress allow-list when NetworkPolicy is enabled |
| `set_values` | `{}` | Extra Helm `--set` overrides, applied last |
| `atomic` | `true` | Roll back on a failed install or upgrade |

### Terraform module `probectl`: outputs

`namespace`, `release_name`, `release_status`, `chart_version`, `app_version`
and `secret_name` ([`outputs.tf`](../deploy/terraform/modules/probectl/outputs.tf)).

### Terraform provider `probectl`

Provider arguments ([`provider.go`](../internal/terraformprovider/provider.go)):

| Argument | Environment variable | Meaning |
| --- | --- | --- |
| `api_url` | `PROBECTL_API_URL` | The schema marks it optional, but configuration fails unless you set it, in the block or in the variable ([`validateAPIURL`](../internal/terraformprovider/provider.go)). Base URL of your control plane |
| `tenant` | `PROBECTL_TENANT` | Tenant for tenant-scoped resources |
| `token` | `PROBECTL_API_TOKEN` | Bearer token, marked sensitive |
| `ca_file` | `PROBECTL_CA_FILE` | PEM bundle that replaces system roots. Empty uses the system store |

Resources and the routes they call:

| Resource | Route | Notes |
| --- | --- | --- |
| `probectl_test` | `/v1/tests` | `name` and `type` required; `interval_seconds` defaults to 60 and `enabled` to true. Without `timeout_seconds` the server gives what fits the type, such as 10 for a web page. `tags = { region = "north" }` gives it [tags](tenant-tags.md); those of a rule or an import are no difference. `terraform import` takes the test's id |
| `probectl_alert_route` | `/v1/alerts` | `type` defaults to `threshold`; a `type = "trap"` rule takes one `trap` block. A `channel` with `type = "saved"` and a `channel_id` tells a [notification channel](alerting.md#channels) that the console holds. `terraform import` takes the rule's id. See [Alerting](alerting.md#trap-rules) |
| `probectl_notification_channel` | `/v1/notification-channels` | A place where people read messages: `name`, `type` (`email`, `slack`, `teams`, `pagerduty`, `opsgenie`, `webhook`), then `recipients` or `url` and `secret`. `incidents` says which [incidents](glossary.md#incident) it hears about, and `summary` how often it gets a summary. The server never gives `url` and `secret` back, so a change of those in the console does not show |
| `probectl_maintenance_window` | `/v1/alerts/maintenance` | A time in which nobody is told: `name`, `starts_at`, `ends_at`, and `rule_ids` or `match`. Without both it silences every rule |
| `probectl_provider_tenant` | `/provider/v1/tenants` | `slug` and `name` required; changing `slug` forces a new tenant; destroy runs the offboard action. The route is in `ee/provider`, which the control plane attaches only when the license has `license.FeatureProviderPlane` ([`ee_attach.go`](../cmd/probectl-control/ee_attach.go)), so it needs the [MSP](glossary.md#msp) edition ([Editions](editions.md)) |
| `probectl_api_resource` | any path | For what has no resource of its own. `method` and `path` required; `body` is a JSON string, `id_attribute` defaults to `id`. What a `POST` made is changed with `PUT` and destroyed with `DELETE` at its path with `/{id}`; `update_path` and `delete_path` say otherwise. What a `PUT` made is only destroyed if you set `delete_path`, and destroy warns without it. It does not see what somebody changes elsewhere |

Read-only data sources come in pairs: `probectl_test` and `probectl_tests`,
`probectl_agent` and `probectl_agents`, `probectl_tenant` and
`probectl_tenants`. The tenant pair reads lifecycle metadata from the provider
plane and never sends the tenant header. A complete example with an aliased
provider for the operator token is in
[`examples/provider-data-sources`](../deploy/terraform/examples/provider-data-sources/main.tf).

### Terraform module `probectl-resources`: inputs

Source: [`variables.tf`](../deploy/terraform/modules/probectl-resources/variables.tf).
Required: `api_url`, `tenant`, `tests`. Optional: `token` (sensitive, default
`""`), `alert_routes`, `slos`, `integrations`, `provider_tenants`,
`resources` (all default `{}`). Outputs: `resource_keys` and `resource_count`.

| Input | Request it sends |
| --- | --- |
| `tests` | `POST /v1/tests` |
| `alert_routes` | `POST /v1/alerts` |
| `slos` | `POST /v1/slos` unless the entry sets `path`. The server serves only `GET /v1/slos` ([`openapi.json`](../internal/control/openapi.json)), so a default `slos` entry fails; [SLOs](glossary.md#slo) (service level objectives) load from files, as the [cost and SLO journey](journeys/cost-and-slo-governance.md) describes. Use `resources` with an explicit `method` and `path` for any route that does accept writes |
| `integrations` | `POST /v1/alerts/test-channel` unless the entry sets `method` and `path` |
| `provider_tenants` | `POST /provider/v1/tenants` |
| `resources` | The `method`, `path` and `body` you give |

### `probectl` command lines used here

`probectl api <method> <path>` calls any JSON path on the served API. Pass a
body with `--body JSON` and query parameters with `--query k=v`. The global
flags are `--url`, `--token`, `--tenant` and `--ca-file`, each with a matching
`PROBECTL_API_URL`, `PROBECTL_API_TOKEN`, `PROBECTL_TENANT` and
`PROBECTL_CA_FILE` variable (`go run ./cmd/probectl help` prints them). Run
without a method and path, the command prints `api: expected <method> <path>`
and exits with status 2.

`probectl vantage deploy --dir <terraform-root> [--apply]` plans, or with
`--apply` applies, a tenant-owned cloud sensor. It looks for `terraform` on
`PATH`, then `tofu`, runs `init`, then `plan` or `apply`
([`vantage.go`](../internal/cli/vantage.go)). The roots are
`deploy/terraform/examples/vantage-aws`, `vantage-azure` and `vantage-gcp`;
the [Terraform README](../deploy/terraform/README.md#tenant-owned-cloud-vantages)
explains their inputs.

### Shipped GitOps files

| File | Kind | Purpose |
| --- | --- | --- |
| `argocd/application.yaml` | `Application` | One release, `values-medium.yaml`, automated sync with `prune` and `selfHeal`, `CreateNamespace` and `ServerSideApply` on |
| `argocd/applicationset-multiregion.yaml` | `ApplicationSet` | One application per region, list generator |
| `argocd/argocd-cm-kyverno-health.yaml` | `argocd-cm` patch | Health checks so Argo CD waits for the agent chart's Kyverno policies. See [Image admission](ops/image-admission.md#image-integrity-admission-kubernetes) |
| `flux/ocirepository.yaml` | `OCIRepository` | Signed chart source, cosign identity check |
| `flux/helmrelease.yaml` | `HelmRelease` | The release, with install and upgrade remediation |

## Hand over from Terraform to Argo CD

Terraform is the clean bootstrap path. Argo CD is the continuing drift
controller. If both manage the same Helm release, each will undo the other.
After the first install, import or remove the Terraform `helm_release`
ownership, then let Argo CD adopt the release. The [Terraform README](../deploy/terraform/README.md#two-region-reference)
records the same rule.

## When it fails

| You see | Cause | Fix |
| --- | --- | --- |
| `Set image_digest to the signed sha256 release digest` | `image_digest` and `image_tag` are both empty | Set `image_digest` ([`main.tf`](../deploy/terraform/modules/probectl/main.tf)) |
| `image_digest must be empty or sha256 followed by exactly 64 lowercase hexadecimal characters` | The value has the wrong shape, for example the manifest placeholder | Use the real digest ([`variables.tf`](../deploy/terraform/modules/probectl/variables.tf)) |
| Helm refuses to render, naming `control.trustedProxies` | The ingress is on and no proxy CIDR is set | Set `trusted_proxies`, or the manifest value |
| `api_url must be https; http is allowed only for loopback` | The provider's `api_url` is plain `http` on a non-loopback host | Serve the API over TLS ([`provider.go`](../internal/terraformprovider/provider.go)) |
| `terraform destroy` leaves a resource behind | The `probectl-resources` module had no `PROBECTL_API_TOKEN` in the environment, or the create response held no `id` | Export the token and keep `.probectl-state/` |
| Argo CD or Flux reverts your `kubectl edit` | That is the reconcile loop doing its job | Change the file in Git |

## What the CI gates check

| Gate | What it runs | Source |
| --- | --- | --- |
| `make terraform-gate` | `terraform fmt -recursive -check`, a stubbed `probectl-resources` create/destroy credential-channel proof, `terraform validate` on the single-region and two-region roots, and `terraform test` on the four `vantage-*` modules | [`Makefile`](../Makefile) |
| `make gitops-gate` | `scripts/check_gitops_manifests.sh`, run once with `SELFTEST` (plants weakened Kyverno checks and expects each to be caught) and once for real | [`Makefile`](../Makefile) |
| `make helm-gate` | Chart hardening assertions and lint for every profile, plus the install-doc render checks. See the [chart README](../deploy/helm/README.md#reference-values) | [`Makefile`](../Makefile) |

The CI job that runs the Helm checks is `helm-gate`; `make gitops-gate` runs
inside it, and that is the name to require in
[branch protection](ops/branch-protection.md). Two checks tie this page to the
deploy files. [`check_helm_hardening.sh`](../scripts/check_helm_hardening.sh)
requires the complete ingress-nginx proxy-ssl Secret shape, `tls.crt`,
`tls.key` and `ca.crt`, in the deploy files and on this page.
[`gitopscheck.go`](../scripts/gitopscheck.go) rejects a GitOps file that holds
a secret-bearing field, so every manifest names a Secret instead.

## Related pages

- [Install across many sites](ops/install-front-door.md) deploys the control plane through a signed bundle and a staged plan.
- [Install](install.md) covers Compose and Helm by hand.
- [Deploying agents](deploying-agents.md) says which sensor produces which data.
- [Multi-region](multi-region.md), [Disaster recovery](ops/dr.md) and [Region failover](runbooks/region-failover.md) cover the two-region topology.
- [Hardening](hardening.md) is the public hardening checklist.
