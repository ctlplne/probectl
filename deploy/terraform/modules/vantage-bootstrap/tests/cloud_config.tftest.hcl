# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

variables {
  cloud            = "aws"
  secret_reference = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:vantage-red-A1b2C3"
  vantage = {
    tenant_id      = "00000000-0000-4000-8000-000000000001"
    name           = "eu-red"
    site           = "probe-eu"
    region         = "eu-west-1"
    enrollment_url = "https://enroll.example:8443"
    agent_address  = "enroll.example:9443"
    control_ca_pem = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
  }
}

run "tenant_enrollment_and_trust" {
  command = plan

  assert {
    condition = yamldecode(output.cloud_config).runcmd[0] == [
      "/usr/local/sbin/probectl-vantage-enroll", "aws", var.secret_reference,
      var.vantage.tenant_id, var.vantage.enrollment_url, var.vantage.name, var.vantage.region, "",
    ]
    error_message = "Cloud-init must pass only the secret reference and the intended tenant's enrollment metadata."
  }

  assert {
    condition = yamldecode(one([
      for f in yamldecode(output.cloud_config).write_files : f.content if f.path == "/etc/probectl-vantage/agent.yaml"
    ])).tls.ca_file == "/etc/probectl-vantage/control-ca.pem"
    error_message = "The agent and its first enrollment must share the verified control-plane trust."
  }

  assert {
    condition = yamldecode(one([
      for f in yamldecode(output.cloud_config).write_files : f.content if f.path == "/etc/probectl-vantage/agent.yaml"
      ])).agent.labels == {
      site         = var.vantage.site
      region       = var.vantage.region
      network_role = "cloud"
      provider     = var.cloud
    }
    error_message = "The cloud canary must use the labels the owned-vantage map expects."
  }

  assert {
    condition = strcontains(one([
      for f in yamldecode(output.cloud_config).write_files : f.content
      if f.path == "/etc/systemd/system/probectl-agent.service.d/60-probectl-vantage.conf"
    ]), "Requires=probectl-vantage-metadata.service\nAfter=probectl-vantage-metadata.service")
    error_message = "The canary must start only after the workload identity metadata firewall succeeds."
  }
}

run "azure_read" {
  command = plan

  variables {
    cloud            = "azure"
    secret_reference = "https://test-vantage.vault.azure.net/secrets/enrollment"
    azure_client_id  = "00000000-0000-4000-8000-000000000101"
  }

  assert {
    condition = yamldecode(output.cloud_config).runcmd[0] == [
      "/usr/local/sbin/probectl-vantage-enroll", "azure", var.secret_reference,
      var.vantage.tenant_id, var.vantage.enrollment_url, var.vantage.name, var.vantage.region, var.azure_client_id,
    ]
    error_message = "The Azure bootstrap must carry the exact secret reference and managed identity."
  }
}

run "gcp_read" {
  command = plan

  variables {
    cloud            = "gcp"
    secret_reference = "vantage-project:enrollment"
  }

  assert {
    condition     = yamldecode(output.cloud_config).runcmd[0][1] == "gcp" && yamldecode(output.cloud_config).runcmd[0][2] == var.secret_reference
    error_message = "The GCP bootstrap must carry the exact project and secret."
  }
}

run "refuse_join_token_as_input" {
  command = plan

  variables {
    secret_reference = "pjt_${join("", [for i in range(4) : "0123456789abcdef"])}"
  }

  expect_failures = [output.cloud_config]
}

run "stock_image_installs_a_pinned_package_first" {
  command = plan

  variables {
    agent_package = {
      url    = "https://downloads.example/probectl/probectl-agent_0.8.0_linux_amd64.rpm"
      sha256 = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
    }
  }

  assert {
    condition = yamldecode(output.cloud_config).runcmd[0] == [
      "/usr/local/sbin/probectl-vantage-install",
      "https://downloads.example/probectl/probectl-agent_0.8.0_linux_amd64.rpm",
      "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0",
    ]
    error_message = "A stock image must install the pinned package before enrolling."
  }

  assert {
    condition     = yamldecode(output.cloud_config).runcmd[1][0] == "/usr/local/sbin/probectl-vantage-enroll"
    error_message = "Enrollment must follow the install."
  }

  assert {
    condition = strcontains(one([
      for f in yamldecode(output.cloud_config).write_files : f.content if f.path == "/usr/local/sbin/probectl-vantage-install"
    ]), "sha256sum --check")
    error_message = "The installer must verify the package's pinned SHA-256 before installing it."
  }

  assert {
    condition     = contains(yamldecode(output.cloud_config).packages, "nftables")
    error_message = "A stock image needs nftables for the metadata guard."
  }
}

run "prepared_image_is_unchanged" {
  command = plan

  assert {
    condition     = length(yamldecode(output.cloud_config).runcmd) == 1 && !can(yamldecode(output.cloud_config).packages)
    error_message = "Without agent_package the prepared-image cloud-init is unchanged."
  }
}

run "refuse_an_unverifiable_package" {
  command = plan

  variables {
    agent_package = {
      url    = "http://downloads.example/probectl/probectl-agent.rpm"
      sha256 = "not-a-hash"
    }
  }

  expect_failures = [var.agent_package]
}
