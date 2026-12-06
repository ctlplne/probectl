# probectl resources Terraform module

This module lets Terraform drive probectl's served API resources through the
`probectl api` command. It is a source-available, self-hosted replacement path
for teams that want reviewed Terraform plans for tests, alert routes, SLO
definitions, integrations, and Provider/MSP tenant bootstrap without installing
the native provider plugin.

It does **not** call a probectl-managed SaaS endpoint. `api_url` must point at
the operator's own control plane. Secrets are passed to the local `probectl`
process as environment variables for the provisioner; as with all Terraform
automation, protect the state backend and CI logs.
JSON request bodies travel on stdin via `--body-file -`; bearer tokens come
from `PROBECTL_API_TOKEN`. Neither is placed in the CLI's command line. API
response bodies are not written to provisioner output.
The resource state retains only a change-detection hash of the request body,
not the raw body. Keep Terraform input files and plan artifacts private.

## Lifecycle (create, update, destroy)

Each resource is applied with `probectl api`, and the created resource's id is
recorded under `${path.module}/.probectl-state/`. `terraform destroy` issues the
matching `probectl api DELETE` for every resource it created, so tearing down the
Terraform configuration also removes the resources from the control plane (RTO-11
— previously destroy left them live). A resource whose create response carries no
`id` is skipped on destroy (best-effort).

A Terraform **destroy-time** provisioner may read only `self`, never variables,
so the delete sources the control-plane URL / tenant / path from the resource's
own state but reads the token from the ambient **`PROBECTL_API_TOKEN`**
environment variable. Export it (the same token as `token`) in the shell / CI job
that runs `terraform destroy`, or the delete cannot authenticate. Keep the
`.probectl-state/` directory alongside the Terraform state.

## Example

```hcl
module "probectl_resources" {
  source = "../../modules/probectl-resources"

  api_url = "https://probectl.example.com"
  tenant  = var.tenant_id
  token   = var.probectl_token

  tests = {
    edge_dns = {
      name             = "edge dns"
      type             = "dns"
      target           = "1.1.1.1"
      interval_seconds = 30
      timeout_seconds  = 3
      enabled          = true
      params           = { qtype = "A" }
    }
  }

  alert_routes = {
    loss = {
      name       = "packet loss"
      metric     = "probectl_probe_loss_ratio"
      type       = "threshold"
      comparison = "gt"
      threshold  = 0.05
      severity   = "warning"
      enabled    = true
      channels = [{
        type = "webhook"
        url  = "https://hooks.internal.example/probectl"
      }]
    }
  }

  provider_tenants = {
    acme = {
      name = "Acme Networks"
      slug = "acme"
    }
  }

  resources = {
    netbox_smoke = {
      method = "GET"
      path   = "/v1/cmdb/lookup?key=core-sw1.example.com"
    }
  }
}
```

## Native provider

The native `terraform-provider-probectl` binary is also shipped. Use it when you
want Terraform state to track typed probectl resources directly:
`probectl_test`, `probectl_alert_route`, `probectl_provider_tenant`, and
`probectl_api_resource`. It also supplies read-only by-ID and bounded-list data
sources for tenants, tests, and agents (`probectl_tenant(s)`,
`probectl_test(s)`, and `probectl_agent(s)`). This module remains the no-plugin
path for bootstrap, restricted CI runners, and environments that deliberately
avoid provider installation.
