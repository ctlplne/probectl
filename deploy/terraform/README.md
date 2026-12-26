# deploy/terraform/

Terraform modules for deploying probectl. **Terraform** is
infrastructure-as-code: you declare the desired end state in `.tf` files and
`terraform apply` makes the live system match it. A **module** is Terraform's
reusable unit — a folder of configuration with typed inputs and outputs,
invoked like a function — and this one is a wall socket: a small, fixed plug
shape on the front (the variables below), the wiring hidden behind the
plate. The core module deploys the hardened
Helm chart plus the sensitive config as a Kubernetes Secret, on **any**
Kubernetes cluster (EKS/GKE/AKS/OpenShift/k3s) — provision the cluster + managed
Postgres with your cloud's own modules and pass the DSN (the database
connection string) in.

```text
deploy/terraform/
├── modules/probectl/                 # Helm release + Secret + namespace
│   └── versions.tf · variables.tf · main.tf · outputs.tf
├── modules/probectl-resources/       # API resources through `probectl api`
│   └── versions.tf · variables.tf · main.tf · outputs.tf · README.md
└── examples/
    ├── kubernetes/                   # deployment root you can `terraform apply`
    │   └── main.tf · variables.tf · terraform.tfvars.example
    ├── two-region/                   # two Kubernetes failure domains, one writer
    │   └── main.tf · variables.tf · outputs.tf · terraform.tfvars.example
    └── provider-data-sources/        # native provider read-only lookups/pages
        └── main.tf
```

The module requires Terraform >= 1.5 with the `hashicorp/helm` (~> 2.12) and
`hashicorp/kubernetes` (~> 2.25) providers (`versions.tf`) — **providers** are
Terraform's drivers, the plugins that each speak one API (here: Helm releases
and the Kubernetes API). It is kept honest in
CI: the `terraform-gate` job runs `make terraform-gate` — `terraform fmt
-recursive -check`, tracked-provider-lock checks, and read-only-lockfile
`terraform init` plus validation of the shipped Kubernetes roots and vantage
module tests. The checked-in root locks pin provider versions and official
package hashes for Darwin ARM64 and Linux AMD64/ARM64; reusable child modules
do not own a lock. The `provider-data-sources` and `trap-alert-rules` examples
use a locally mirrored probectl provider whose `ctlplne/probectl` registry
entry is not published yet; they cannot obtain a registry lock at present.
Use only the signed provider binary from the matching release, and write the
lock from it yourself, as [Install and pin the provider](#install-and-pin-the-provider)
shows.

## Quickstart

```bash
cd deploy/terraform/examples/kubernetes
cp terraform.tfvars.example terraform.tfvars   # fill in (never commit real secrets)
# Create ./private/probectl-egress.yaml and set egress_values_file in terraform.tfvars.
# Name the actual database, bus, store, IdP and feed proxy CIDRs and ports.
terraform init -lockfile=readonly
terraform apply
```

A successful `apply` means the release rolled out — not that probectl is doing
anything useful yet. Data appears once agents are deployed and reporting:
[`docs/getting-started.md`](../../docs/getting-started.md) is the zero →
first-data path, and [`docs/deploying-agents.md`](../../docs/deploying-agents.md)
catalogs which agent produces which data plane.

## Tenant-owned cloud vantages

Use `examples/vantage-aws`, `examples/vantage-azure`, or `examples/vantage-gcp`
as the Terraform root. Each entry in `vantages` launches one Linux canary VM.
Select multiple regions by adding entries with distinct VM names and distinct
enrollment secrets. Existing private networks must route to the control plane's
HTTPS and agent mTLS listeners, the regional secret service, and the intended
probe targets. The modules create no public address or ingress rule.

Each VM needs cloud-init, systemd, nftables, the verified probectl canary
package, and the matching cloud CLI (`aws`, `az`, or `gcloud`). Two ways:

- **A stock image, no baking.** Set `agent_package` on the vantage to the
  canary package's HTTPS URL (`.deb` or `.rpm`, from a release you verified
  as in [Verify release artifacts](../../docs/ops/verify-artifacts.md)) and
  that file's SHA-256. At first boot the VM downloads it over HTTPS, refuses
  anything whose SHA-256 differs, installs it, and installs nftables. Amazon
  Linux 2023 already carries the `aws` CLI and Google's images carry
  `gcloud`, so a stock image works there; an Azure image still needs the
  `az` CLI. The URL is fetched by your VM from where you host it (your own
  bucket, or the release page); probectl itself fetches nothing.
- **A prepared image.** Bake all of the above into an image with the probectl
  service disabled and no agent identity, and leave `agent_package` unset.

Either way the provisioning profile installs the tenant's configuration and
starts the shipped non-root service after the tenant-bound enrollment
succeeds.

Mint one join token for the intended tenant and keep it in an existing cloud
secret. Supply the secret's identifier and the public control-plane CA. The VM
uses its role or managed identity to read that single secret, passes the token
to `probectl-agent enroll` through standard input, and keeps the issued mTLS
identity on disk. Terraform state and cloud-init configuration carry only the
secret reference and public enrollment metadata.

Before starting the canary, the VM installs an nftables rule that blocks the
canary user's access to workload identity metadata endpoints. DNS on a shared
metadata address stays available. Enrollment runs separately as root and can
read the VM identity.

In the selected example, put the `vantages` map in `terraform.tfvars`.
For an AWS vantage, the shape is:

```hcl
vantages = {
  eu-west = {
    vantage = {
      tenant_id      = "00000000-0000-4000-8000-000000000001"
      name           = "probe-eu-west"
      site           = "cloud-eu"
      region         = "eu-west-1"
      enrollment_url = "https://control.example:8443"
      agent_address  = "control.example:9443"
      control_ca_pem = <<-PEM
        -----BEGIN CERTIFICATE-----
        <public control-plane CA certificate body>
        -----END CERTIFICATE-----
        PEM
    }
    placement = {
      ami_id             = "<prepared regional AMI ID>"
      instance_type      = "<instance type for the image>"
      subnet_id          = "<private subnet ID>"
      security_group_ids = ["<probe security group ID>"]
    }
    enrollment_secret_arn = "<full Secrets Manager ARN>"
  }
}
```

| Cloud | `placement` fields | Enrollment reference |
| --- | --- | --- |
| AWS | `ami_id`, `instance_type`, `subnet_id`, `security_group_ids` | `enrollment_secret_arn`. Use a secret in the same account and region encrypted with the AWS-managed Secrets Manager key. |
| Azure | `resource_group_name`, `image_id`, `size`, `subnet_id`, `security_group_id`, `admin_ssh_public_key` | `enrollment_secret = { vault_id = "<vault ARM resource ID>", name = "<secret name>" }`. Use an RBAC Key Vault in the deployment subscription. |
| GCP | `project_id`, `image`, `machine_type`, `zone`, `subnetwork` | `enrollment_secret_name`. Use a secret in the same project and a zone in the vantage region. |

With the operator's cloud credentials configured, run the command for the
selected root. The first command prints the plan. The second opens Terraform's
confirmation before applying it.

```sh
probectl vantage deploy --dir deploy/terraform/examples/vantage-aws
probectl vantage deploy --dir deploy/terraform/examples/vantage-aws --apply
```

The examples accept Terraform or OpenTofu and use the chosen root's state.
When a plan replaces a VM, issue a fresh join token in that VM's secret before
applying. VM restarts keep the existing identity and use normal SVID rotation.
Check the tenant's Agents page for the new name, site, and region before
assigning canaries. [Agent enrollment and rotation](../../docs/agent/enrollment.md)

## Module interface (`modules/probectl`)

### Inputs

| Variable | Type | Default | Description |
| -------- | ---- | ------- | ----------- |
| `ingress_host` | string | — (required) | External hostname for the HTTPS ingress |
| `database_url` | string (sensitive) | — (required) | Postgres writer DSN (`sslmode=verify-full` plus `sslrootcert`) |
| `database_read_url` | string (sensitive) | `""` | optional region-local verified TLS read-replica DSN, injected only through the Secret |
| `envelope_key` | string (sensitive) | — (required) | base64 32-byte KEK (`openssl rand -base64 32`) |
| `session_hmac_key` | string (sensitive) | — (required) | hex 32-byte session HMAC key (`openssl rand -hex 32`) |
| `size` | string | `medium` | `small`/`medium`/`large`/`multiregion` reference profile (or `""` for chart defaults) |
| `chart` | string | `../../helm/probectl` | chart path (local) or repo/OCI ref |
| `chart_version` | string | `""` | pin a chart version (repo/OCI charts) |
| `release_name` | string | `probectl` | Helm release name |
| `namespace` / `create_namespace` | string / bool | `probectl` / `true` | target namespace |
| `ingress_tls_secret` | string | `probectl-tls` | TLS Secret reused by the ingress and HTTPS control listener |
| `ingress_backend_tls_trust_secret` | string | `probectl-backend-ca` | pre-created ingress-nginx proxy-ssl Secret containing `tls.crt`, `tls.key`, and `ca.crt` for the control listener issuer |
| `ingress_backend_tls_server_name` | string | `""` (derives `ingress_host`) | DNS SAN expected on the control listener certificate |
| `gateway` | object | `null` | The Gateway in front, in place of ingress-nginx: `name`, `namespace`, `listener`, `http_listener`, `ca_config_map` |
| `image_repository` | string | `""` | optional approved-mirror repository override |
| `image_digest` | string | `""` (fails precondition) | required signed control image digest, `sha256:<64 lowercase hex>` |
| `image_tag` | string | `""` | deprecated compatibility input; accepts only `<version>@sha256:<digest>` and passes only the digest |
| `oidc_issuer` / `oidc_client_id` / `oidc_client_secret` / `oidc_redirect_url` | string | `""` | SSO config (secret goes to the Secret, not the ConfigMap) |
| `values_files` | list(string) | `[]` | extra values files applied after the size preset; supply the operator-owned control egress allow-list here |
| `set_values` | map(string) | `{}` | extra Helm `--set` overrides |
| `atomic` | bool | `true` | roll back automatically on a failed install/upgrade |

### Outputs

`namespace`, `release_name`, `release_status`, `chart_version`, `app_version`,
`secret_name`.

The writer and optional read-replica DSNs must use `sslmode=verify-full`
and a nonempty `sslrootcert`. `verify-ca` omits hostname verification. The examples use the image's public
CA bundle at `/etc/ssl/certs/ca-certificates.crt`. For a private PostgreSQL CA,
create a ConfigMap containing `ca-bundle.crt`, set
`control.trustBundle.existingConfigMap` through `set_values`, and use
`sslrootcert=/etc/probectl/trust/ca-bundle.crt` in both DSNs. The chart mounts
that bundle in the control and migration containers. A runtime Secret can hide
the DSN from Helm, so the control-plane config loader also enforces this rule
at startup for multi-tenant and regulated profiles.

### How secrets are handled

The module writes `PROBECTL_ENVELOPE_KEY` / `PROBECTL_SESSION_HMAC_KEY` /
`PROBECTL_DATABASE_URL` / optional `PROBECTL_DATABASE_READ_URL` (and the OIDC
client secret) into a Kubernetes `Secret` and sets the chart's
`secrets.existingSecret` to it — so no credential is ever rendered into the
ConfigMap or the Helm release values. Mark `database_url` / `envelope_key` /
`session_hmac_key` / `oidc_client_secret` sensitive (they are) and source them from your secret
manager or CI variables; never commit `terraform.tfvars` (the file `apply`
reads variable values from).

One Terraform reality to plan around: Terraform records everything it manages
in its **state** (the `terraform.tfstate` file, or a remote state backend).
Marking a variable `sensitive` redacts it from plan/apply *output* — the value
still lands in state. So treat the state backend with the same access control
and encryption as the secrets themselves.

## Two-region reference

`examples/two-region` is the selected BL-029/031 reference topology. It invokes
the same module twice with provider aliases, once for each independent
Kubernetes API failure domain. Both releases use the hardened
`values-multiregion.yaml` profile and the same stable, fenced writer endpoint;
each receives its own local read-replica DSN through a Secret. The
`region_a.egress_values_file` and `region_b.egress_values_file` paths supply
separate NetworkPolicy peers and ports for each cluster; create both files
before applying. The declared metadata contract is synchronous PostgreSQL replication, RPO `0`, and RTO
`<=60s`. Those are test thresholds, not a promise: a deployment receipt must
measure them before making the claim.

The root intentionally does not provision a cloud network, Kubernetes cluster,
database, DNS failover, ClickHouse replica, or object bucket. Those are
operator-owned infrastructure choices. This keeps probectl cloud-agnostic and
avoids silently granting a module broad cloud-account privileges. Supply two
kubeconfigs plus existing TLS/trust Secrets and a TLS writer/read DSN. Keep its
Terraform state encrypted and access-controlled because, like the single-region
root, it contains sensitive inputs.

ArgoCD's matching two-region `ApplicationSet` lives at
`deploy/gitops/argocd/applicationset-multiregion.yaml`. Terraform is the clean
bootstrap path; ArgoCD is the continuing desired-state/drift controller. Do not
let both own the same Helm release after handoff: import or remove the Terraform
`helm_release` ownership as documented in the live change record, then prove an
out-of-band annotation is self-healed by ArgoCD.

### Security posture

The deployed release inherits the chart's hardening: HTTPS on the control
listener and ingress, HSTS, no plaintext API hop, a non-root,
read-only-root-FS, all-caps-dropped pod, and a NetworkPolicy that is **on in
every profile** (with two documented holes you tighten per deployment — the
`large` profile ships the filled egress allow-list). `medium` and above add a
PodDisruptionBudget; `large` adds the HPA. See
[`../helm/README.md`](../helm/README.md) and
[`../../docs/iac-gitops.md`](../../docs/iac-gitops.md).

## Native probectl provider

`terraform-provider-probectl` is the native provider binary for managing served
probectl resources after the control plane is reachable. It speaks only to the
operator's self-hosted `api_url`; it does not call a probectl-managed SaaS
endpoint. Remote API URLs must be HTTPS. Plain `http` is accepted only for
loopback development and tests.

Configuration is env-friendly:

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
```

`PROBECTL_API_URL`, `PROBECTL_TENANT`, and `PROBECTL_API_TOKEN` are supported
for CI systems. The provider sends `X-Probectl-Tenant` on tenant-scoped `/v1`
resources, uses bearer auth when a token is configured, and keeps all outbound
TLS policy inside `internal/crypto`.

For an API issued by a private CA, set `ca_file` in the provider block or
`PROBECTL_CA_FILE` to the PEM trust bundle on the machine running Terraform.
The bundle replaces system roots for that provider; an empty setting uses the
system trust store. Missing or malformed bundles fail during configuration.
Certificate and hostname verification remain enabled, including on localhost.

### Install and pin the provider

The provider is not in a registry, so Terraform reads it from a filesystem
mirror. There is one for Linux, and from v0.7.16 on for a Mac and for Windows.
Download the binary for your machine from the release and verify its
signature first ([Verify artifacts](../../docs/ops/verify-artifacts.md)). Then put
it in the mirror and write the lock from it:

```bash
version=0.7.15; platform=linux_amd64; mirror="$HOME/probectl-tf-mirror"
dir="$mirror/registry.terraform.io/ctlplne/probectl/$version/$platform"
mkdir -p "$dir"
install -m 755 "terraform-provider-probectl_v${version}_${platform}" "$dir/terraform-provider-probectl_v${version}"
terraform providers lock -fs-mirror="$mirror" -platform="$platform" ctlplne/probectl
terraform init -lockfile=readonly -plugin-dir="$mirror"
```

Commit the `.terraform.lock.hcl` that this writes. It holds the hash of the
binary you verified, so from then on `init` refuses a provider whose bytes
differ. On an upgrade, verify the new binary and run the `lock` line again. With
OpenTofu, name the first folder `registry.opentofu.org`. For development, point
`dev_overrides` at a local `bin/` directory instead.

Resources:

- `probectl_test` -> `/v1/tests`; `terraform import` takes the test's id, and
  **Copy as code** in the menu of a test writes the resource and its `import` block
- `probectl_alert_route` -> `/v1/alerts` (threshold, baseline and trap rules;
  a `type = "trap"` rule takes one `trap` block — `trap_oid`, optional
  `clear_trap_oid`, `device`, `varbind_oid` + `varbind_value`, `hold_seconds`
  (default 900) — and no `metric`; see
  [`examples/trap-alert-rules`](examples/trap-alert-rules/main.tf) and
  [`docs/alerting.md`](../../docs/alerting.md#trap-rules)); `terraform import` takes
  the rule's id, and a `channel` with `type = "saved"` and a `channel_id` tells a
  notification channel that the console holds
- `probectl_notification_channel` -> `/v1/notification-channels`: chat, pager, mail
  or webhook, which incidents it hears about, and its summary
- `probectl_maintenance_window` -> `/v1/alerts/maintenance`: a time in which nobody
  is told
- `probectl_provider_tenant` -> `/provider/v1/tenants`
- `probectl_api_resource` -> anything else that the API can do, such as an SLO. What
  a `POST` made is changed with `PUT` and destroyed with `DELETE` at its own path

Read-only data sources use singular/by-ID and plural/bounded-page pairs:

- `probectl_test` (`test_id`) and `probectl_tests` (`after`, `limit`) read
  tenant-scoped synthetic tests;
- `probectl_agent` (`agent_id`) and `probectl_agents` (`after`, `limit`) read
  tenant-scoped registered agents; and
- `probectl_tenant` (`tenant_id`) and `probectl_tenants` read lifecycle metadata
  from the separate Provider/MSP privilege domain. They never read tenant
  telemetry and never send `X-Probectl-Tenant` to `/provider/*`.

List data sources return at most `limit` records (default 200, maximum 1000).
When `next_cursor` is non-empty, pass it as `after` in another data source to
read the next page. See the complete
[`provider-data-sources` example](examples/provider-data-sources/main.tf),
including an aliased provider for the separate Provider/MSP operator token.

```hcl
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

resource "probectl_alert_route" "loss" {
  name       = "packet loss"
  metric     = "probectl_probe_loss_ratio"
  comparison = "gt"
  threshold  = 0.05
  severity   = "warning"
  channel {
    type = "webhook"
    url  = "https://hooks.internal.example/probectl"
  }
}

# D-61: a trap rule matches the tenant's stored, authenticated SNMP traps
# instead of a metric (no metric/comparison/threshold). It resolves on the
# clear trap or when hold_seconds pass without a newer match.
resource "probectl_alert_route" "uplink_down" {
  name     = "core uplink down"
  type     = "trap"
  severity = "critical"
  trap {
    trap_oid       = ".1.3.6.1.6.3.1.1.5.3" # linkDown
    clear_trap_oid = ".1.3.6.1.6.3.1.1.5.4" # linkUp
    varbind_oid    = ".1.3.6.1.2.1.2.2.1.1.3"
    varbind_value  = "3"
    hold_seconds   = 900
  }
  channel {
    type = "webhook"
    url  = "https://hooks.internal.example/probectl/traps"
  }
}

data "probectl_test" "edge_dns" {
  test_id = probectl_test.edge_dns.id
}

data "probectl_agents" "first_page" {
  limit = 200
}
```

## API resources module (`modules/probectl-resources`)

`modules/probectl-resources` lets Terraform manage probectl resources after the
control plane is deployed. It uses Terraform's built-in `terraform_data`
resource and the checked-in `probectl api` command, so it adds no Terraform
provider SDK dependency and talks only to the operator's own `api_url`.

Supported typed maps:

- `tests` -> `POST /v1/tests`
- `alert_routes` -> `POST /v1/alerts`
- `slos` -> `POST /v1/slos/definitions`, each `{ document = file("checkout.yaml") }`
  with one OpenSLO v1 document; `terraform destroy` deletes it by its name
- `integrations` -> defaults to `POST /v1/alerts/test-channel` but can override
  `method` and `path`
- `provider_tenants` -> `POST /provider/v1/tenants`
- `resources` -> advanced arbitrary API operations

The checked-in module remains useful for bootstrap and no-plugin environments;
the native provider is the first-class managed-resource path when operators want
Terraform state to understand probectl resources directly.
