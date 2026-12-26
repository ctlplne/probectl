# probectl control-plane module: a Kubernetes Secret for the sensitive config plus a
# Helm release of the hardened chart. The chart references the Secret via
# secrets.existingSecret, so no credential is rendered into the ConfigMap.

locals {
  namespace = var.create_namespace ? kubernetes_namespace.probectl[0].metadata[0].name : var.namespace

  # The size preset's values file (when chart is a local path) + any extra files.
  size_values  = var.size == "" ? [] : [file("${var.chart}/values-${var.size}.yaml")]
  values_files = concat(local.size_values, [for f in var.values_files : file(f)])
  # image_tag is a deprecated compatibility input. It accepts only the historic
  # <version>@sha256:<digest> form, then discards the mutable display tag.
  image_digest = var.image_digest != "" ? var.image_digest : try(split("@", var.image_tag)[1], "")
  backend_tls_server_name = (
    var.ingress_backend_tls_server_name != ""
    ? var.ingress_backend_tls_server_name
    : var.ingress_host
  )

  # secrets.existingSecret keys mirror the chart's Secret template.
  secret_data = merge(
    {
      PROBECTL_ENVELOPE_KEY     = var.envelope_key
      PROBECTL_SESSION_HMAC_KEY = var.session_hmac_key
      PROBECTL_DATABASE_URL     = var.database_url
    },
    var.database_read_url == "" ? {} : { PROBECTL_DATABASE_READ_URL = var.database_read_url },
    var.oidc_client_secret == "" ? {} : { PROBECTL_OIDC_CLIENT_SECRET = var.oidc_client_secret },
  )

  # Non-sensitive Helm overrides.
  base_set = merge(
    {
      "ingress.host"                   = var.ingress_host
      "ingress.tlsSecretName"          = var.ingress_tls_secret
      "ingress.backendTLS.trustSecret" = var.ingress_backend_tls_trust_secret
      "ingress.backendTLS.serverName"  = local.backend_tls_server_name
      "control.tls.existingSecret"     = var.ingress_tls_secret
      "image.digest"                   = local.image_digest
      "secrets.existingSecret"         = kubernetes_secret.probectl.metadata[0].name
    },
    # AUTHZ-04: the ingress-controller/LB proxy CIDRs the auth throttle trusts.
    # Rendered as a Helm list (control.trustedProxies[i]); the chart refuses to
    # render an ingress-enabled release without it.
    { for idx, cidr in var.trusted_proxies : "control.trustedProxies[${idx}]" => cidr },
    # DPR-1350: a Gateway in front, in place of the chart's Ingress.
    var.gateway == null ? {} : {
      "ingress.enabled"                = "false"
      "gateway.enabled"                = "true"
      "gateway.name"                   = var.gateway.name
      "gateway.namespace"              = var.gateway.namespace
      "gateway.listener"               = var.gateway.listener
      "gateway.httpListener"           = var.gateway.http_listener
      "gateway.host"                   = var.ingress_host
      "gateway.backendTLS.caConfigMap" = var.gateway.ca_config_map
      "gateway.backendTLS.serverName"  = local.backend_tls_server_name
    },
    var.image_repository == "" ? {} : { "image.repository" = var.image_repository },
    var.oidc_issuer == "" ? {} : {
      "oidc.issuer"      = var.oidc_issuer
      "oidc.clientId"    = var.oidc_client_id
      "oidc.redirectUrl" = var.oidc_redirect_url
    },
    var.set_values,
  )
}

resource "kubernetes_namespace" "probectl" {
  count = var.create_namespace ? 1 : 0
  metadata {
    name = var.namespace
    labels = {
      "app.kubernetes.io/managed-by" = "terraform"
      "app.kubernetes.io/part-of"    = "probectl"
    }
  }
}

resource "kubernetes_secret" "probectl" {
  metadata {
    name      = "${var.release_name}-secrets"
    namespace = local.namespace
    labels = {
      "app.kubernetes.io/managed-by" = "terraform"
      "app.kubernetes.io/part-of"    = "probectl"
    }
  }
  type = "Opaque"
  data = local.secret_data
}

resource "helm_release" "probectl" {
  name      = var.release_name
  namespace = local.namespace
  chart     = var.chart
  version   = var.chart_version == "" ? null : var.chart_version

  values = local.values_files

  dynamic "set" {
    for_each = local.base_set
    content {
      name  = set.key
      value = set.value
    }
  }

  # Wait for the rollout, and roll back on failure (clean GitOps/CI behavior).
  atomic          = var.atomic
  wait            = true
  cleanup_on_fail = true

  depends_on = [kubernetes_secret.probectl]

  lifecycle {
    precondition {
      condition     = local.image_digest != ""
      error_message = "Set image_digest to the signed sha256 release digest (legacy image_tag is accepted only as <version>@sha256:<digest>)."
    }
  }
}
