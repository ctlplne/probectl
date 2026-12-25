# Self-hosted / air-gapped OIDC IdP

> - **Kind:** Reference
> - **What it is:** How the [control plane](../glossary.md#control-plane) signs people in through an OpenID Connect ([OIDC](../glossary.md#sso)) identity provider ([IdP](../glossary.md#idp)) that you run yourself, including one inside an [air gap](../glossary.md#air-gap): the login flow, the rules the IdP and the URLs must meet, and how the control plane checks the IdP's certificate.
> - **Why it exists:** A [single sign-on (SSO)](../glossary.md#sso) login that needs a cloud service would break an isolated install. The control plane only needs an IdP it can reach over verified [HTTPS](../glossary.md#tls), so the whole login path stays on your network. This page also records what the IdP does not decide: roles.
> - **Use it when:** You connect probectl to Dex or another OIDC provider, you debug a failed login, or you need to know which IdP settings probectl enforces.
> - **Read before:** [Configuration](../configuration.md) — the home of every `PROBECTL_*` key named here.
> - **Read after:** [SAML 2.0 sign-in](saml.md) — the other way a [tenant](../glossary.md#tenant) can sign in, and [SCIM and ABAC](../scim-abac.md) — how people receive roles, which the IdP does not grant.

## What OIDC does here

The control plane fetches the issuer's discovery document, then the
`token_endpoint` and `jwks_uri` that document names, which may sit on other hosts.
The code treats that fetched content as untrusted and sends every call through one
outbound client ([`oidc.go:27-30`](../../internal/auth/oidc.go),
[`oidc.go:127-131`](../../internal/auth/oidc.go)). The rule that telemetry stays on
your network is [G7-2, no phone-home](../guardrails.md#g7-2--no-phone-home-ever).

OIDC is a login layer on top of OAuth 2.0, the standard protocol for delegated
authorization. An IdP is the system that owns the user directory and the login page. OIDC is the
protocol the control plane uses to ask it who a person is
([`oidc.go`](../../internal/auth/oidc.go), built on the `go-oidc` library). The
IdP's **issuer** is the HTTPS URL that its tokens name as their origin.

OIDC gets a person in the door. It does not decide what they may do. The control
plane reads these claims from the ID token and nothing else:

| Claim | Used for | Code |
| --- | --- | --- |
| `sub` and the verified `iss` | The stable account key (see [How a login is matched to an account](#how-a-login-is-matched-to-an-account)) | [`oidc.go:145-175`](../../internal/auth/oidc.go) |
| `email`, `email_verified` | Matching and creating the account; a login with no email is refused | [`oidc.go:145-175`](../../internal/auth/oidc.go), [`auth.go:860-863`](../../internal/control/auth.go) |
| `name`, else `preferred_username` | Display name | [`oidc.go:159-162`](../../internal/auth/oidc.go) |
| `zoneinfo`, `locale` | The session's time zone and language | [`oidc.go:150-151`](../../internal/auth/oidc.go) |
| `amr`, `acr` | The `mfa` flag (see [Multi-factor flag](#multi-factor-flag)) | [`oidc.go:178-230`](../../internal/auth/oidc.go) |
| `nonce` | Compared with the value minted at login | [`auth.go:867-874`](../../internal/control/auth.go) |

The code reads no `groups` claim and turns no claim into a role
([`oidc.go:145-155`](../../internal/auth/oidc.go) is the whole claim struct).
A claim is a snapshot minted at sign-in, so a group revoked at the IdP would
keep working until the next login. Roles come from one of two places instead:

- **[SCIM](../glossary.md#scim)**: the IdP pushes users and groups to probectl, and a SCIM group maps to
  a probectl role ([`scim.go:377-390`](../../internal/control/scim.go)). See
  [SCIM and ABAC](../scim-abac.md).
- **An admin grant**: a person with the right permission assigns the role in
  probectl.

[RBAC and ABAC](../glossary.md#rbac-and-abac) work the same way whichever IdP you
run, so the self-hosted IdP is not a special case.

SAML (Security Assertion Markup Language) login is not supported. No Go source
file in the repository mentions it, and
[Identity and access](../features/identity-and-access.md) lists it as not yet
supported.

## How the login works

The login is the standard OIDC authorization-code flow with [PKCE](../glossary.md#pkce) (Proof Key for
Code Exchange, defined in RFC 7636, an Internet standards document). Each step names the code that does it.

1. **Start.** `GET /auth/login` resolves the [tenant](../glossary.md#tenant), creates four short-lived
   cookies (`probectl_oauth_state`, `probectl_oauth_nonce`, `probectl_oauth_pkce`,
   `probectl_oauth_tenant`), plus a fifth, `probectl_oauth_brand_tenant`, on a
   branded customer host ([`auth.go:753-754`](../../internal/control/auth.go)), and redirects the browser to the IdP
   ([`auth.go:681-758`](../../internal/control/auth.go)). The cookies are HttpOnly
   and expire after 10 minutes ([`auth.go:118`](../../internal/control/auth.go),
   [`auth.go:1145-1156`](../../internal/control/auth.go)).
2. **Authorize.** The redirect carries the `state`, the `nonce`, and a
   `code_challenge` with `code_challenge_method=S256`. The control plane keeps
   the random `code_verifier` in the PKCE cookie and sends only its [SHA-256](../glossary.md#sha-256)
   challenge to the IdP ([`oidc.go:113-119`](../../internal/auth/oidc.go)).
3. **Return.** The IdP redirects the browser to `GET /auth/callback` with a
   one-time `code`. The callback compares `state` with its cookie in constant
   time, and refuses a login with a missing PKCE cookie
   ([`auth.go:818-850`](../../internal/control/auth.go)). It expires the PKCE
   cookie before the exchange ([`auth.go:851-853`](../../internal/control/auth.go)).
   That does not stop a client that kept the cookie value; the guard against reuse
   is the one-time code at the IdP.
4. **Exchange.** The control plane sends the code and the verifier to the IdP's
   token endpoint, then verifies the ID token: signature, issuer, audience equal
   to the client id, and expiry ([`oidc.go:121-141`](../../internal/auth/oidc.go)).
   An IdP that enforces PKCE refuses a code redeemed without the verifier.
   probectl sends the S256 challenge and the verifier on every login.
5. **Replay check.** The token's `nonce` must equal the nonce cookie. A mismatch
   or a missing cookie refuses the login
   ([`auth.go:865-875`](../../internal/control/auth.go)).
6. **Account and session.** The control plane matches the identity to an account,
   writes an `auth.login` audit record, and sets the session cookie
   ([`auth.go:877-1027`](../../internal/control/auth.go)). Session lifetime and
   cookie flags are in [Configuration](../configuration.md#sso--rbac).

The tests that prove each refusal are
[`TestCallbackRejectsBadState`, `TestCallbackRejectsMissingPKCECookie`,
`TestCallbackRejectsNonceMismatch` and `TestCallbackRejectsMissingNonceCookie`](../../internal/control/auth_integration_test.go),
and
[`TestOIDCProviderRejectsMissingPKCEVerifier` and `TestOIDCProviderRejectsWrongAudience`](../../internal/auth/oidc_test.go).

### How a login is matched to an account

The pair (issuer, subject) is the account's stable key, not the email
([`decideSSOBinding`](../../internal/control/auth.go), tested by
[`TestDecideSSOBinding`](../../internal/control/authz03_binding_test.go)):

- An IdP that reports `email_verified: false` is refused. An absent claim passes this gate ([`auth.go:780-785`](../../internal/control/auth.go)).
- An account already bound to this (issuer, subject) logs in, even if its email
  changed at the IdP.
- An account whose email is bound to a different subject is refused.
- A pre-provisioned account (for example one created by SCIM) with no binding is
  linked on its first login, and only when the IdP reports `email_verified: true`.
  An absent claim does not link.
- With no matching account, the user is created with **no roles**, even when
  `email_verified` is absent ([`auth.go:950-967`](../../internal/control/auth.go)),
  but only when first-login provisioning is allowed, as the next paragraph explains.

First-login provisioning is allowed when `PROBECTL_DEPLOYMENT_PROFILE` is `single` (the
default), or when the login used the tenant's own IdP. Under the `multi-tenant`
and `regulated` profiles, a login through the deployment IdP must match an
account that SCIM or an admin already created in that tenant; otherwise the
callback answers 403 and writes no row
([`auth.go:886-898`](../../internal/control/auth.go),
[`auth.go:948-954`](../../internal/control/auth.go)). The integration test
[`TestCallbackBlocksJITViaFallbackIdPInMultiTenant`](../../internal/control/authz_login_tenant_integration_test.go)
covers it. A deactivated account is refused with 401 even after a valid login
([`auth.go:971-974`](../../internal/control/auth.go)).

### Multi-factor flag

The control plane sets the session's `mfa` flag from the token
([`mfaFromAuthContext`](../../internal/auth/oidc.go)):

- An explicit `mfa` `amr` value sets the flag. Otherwise, `amr` methods must
  cover two different factor categories: knowledge (`pwd`, `pin`, `kba`),
  possession (`otp`, `hwk`, `swk`, `sms`, `tel`, `pop`, `sc`), or inherence
  (`face`, `fpt`, `iris`, `retina`, `vbm`). A lone method or two methods in
  the same category do not assert [MFA](../glossary.md#mfa). Values are case-insensitive.
- Otherwise `acr` must be exactly one of `mfa`, `aal2`, `aal3`, `loa2`, `loa3`
  (case-sensitive). The class can be a bare name, the last path segment of an
  [HTTP](../glossary.md#http)(S) URL with no query or fragment, or the last colon-separated part of a
  `urn:`.

The table of accepted and refused values is
[`TestMFAFromAuthContext`](../../internal/auth/oidc_mfa_test.go). Configure the IdP
to assert `mfa` or an assurance class only after it has checked the factors. The
`PROBECTL_REQUIRE_MFA` key makes the control plane answer 403 to a permission-checked
request from a session without the flag ([`auth.go:654-659`](../../internal/control/auth.go)); see [Configuration](../configuration.md).

## What the IdP and the URLs must satisfy

| Rule | Enforced by | Proof |
| --- | --- | --- |
| The issuer and the redirect URL are absolute `https://` URLs with a host, no credentials and no fragment. | `validateOIDCHTTPSURL` ([`auth.go:289-294`](../../internal/control/auth.go)), called for the deployment IdP ([`auth.go:237-251`](../../internal/control/auth.go)) and for tenant IdPs on save. | read |
| `${issuer}/.well-known/openid-configuration` is reachable from the control plane. The issuer in the document must match the configured issuer. | go-oidc's `NewProvider`, called at [`oidc.go:89`](../../internal/auth/oidc.go). | Library behavior; no probectl test names it. |
| The ID token's audience is the client id. | `oidc.Config{ClientID}` ([`oidc.go:105`](../../internal/auth/oidc.go)). | `TestOIDCProviderRejectsWrongAudience` |
| The IdP honors PKCE `S256` and returns the `nonce`. | The control plane sends both on every login. | Callback tests above |
| The ID token carries a non-empty `email`. | [`auth.go:860-863`](../../internal/control/auth.go). | read |
| Scopes: default `openid`, `email`, `profile`. A tenant IdP may set up to 16 and must include `openid`. | [`oidc.go:93-96`](../../internal/auth/oidc.go), [`auth.go:272-287`](../../internal/control/auth.go). | read |
| RSA public keys in the IdP's JWKS (JSON Web Key Set) have a modulus of at most 4096 bits. | The `go-jose` dependency refuses larger keys, for [GHSA-mgcc-cww5-fp2q](https://github.com/go-jose/go-jose/security/advisories/GHSA-mgcc-cww5-fp2q). | [`TestOIDCJWKParsingBoundsRSAModulus`](../../internal/auth/oidc_jwk_limits_test.go) |
| Behind a branded customer host, the redirect URL's path is exactly `/auth/callback`, with no query, on the same host and port as the request. | `customerCallbackMatches` ([`auth.go:301-317`](../../internal/control/auth.go)). | read |

The redirect URL you register at the IdP must equal
`PROBECTL_OIDC_REDIRECT_URL` byte for byte, because the control plane sends it in
the authorization request ([`oidc.go:98-104`](../../internal/auth/oidc.go)).

## Where the IdP may live

Two kinds of IdP exist, and they are reached differently on purpose.

| | Deployment IdP | Tenant IdP |
| --- | --- | --- |
| Set by | The operator: `PROBECTL_OIDC_ISSUER`, `PROBECTL_OIDC_CLIENT_ID`, `PROBECTL_OIDC_CLIENT_SECRET`, `PROBECTL_OIDC_REDIRECT_URL`, `PROBECTL_OIDC_CA_FILE` | A tenant admin: **Admin & Settings → Identity & access → Your own login: OpenID Connect**, `PUT /v1/identity/settings`, or `probectl identity set-settings` |
| Used when | No enabled tenant row exists | An enabled tenant row exists; it wins for that tenant |
| Address it may have | In-cluster [DNS](../glossary.md#dns), RFC1918 (private), or loopback | A public address only |
| Outbound client | `DeploymentIDPClient`: verified TLS, optional [CA](../glossary.md#ca) bundle ([`oidc.go:63-65`](../../internal/auth/oidc.go)) | `GuardedHTTPClient`: verified TLS plus a dialer that refuses reserved addresses ([`oidc.go:39`](../../internal/auth/oidc.go)) |
| Permission | Not applicable | `directory.read` to read, `directory.write` to write ([`v1.go:233-234`](../../internal/control/v1.go)) |

The tenant IdP is tenant input, so every call to it (discovery, keys, code
exchange) goes through the guarded client. The guard blocks server-side request
forgery (SSRF): a tenant-supplied URL steering the server at internal addresses. That client refuses a connection whose
resolved address is loopback, link-local, metadata, private, carrier-grade NAT
(CGNAT), unspecified or multicast, and it re-checks every redirect hop. If a
proxy is selected, tenant IdP hostnames fail closed because the proxy can
resolve them differently; a direct `NO_PROXY` route stays dial-guarded
([`oidc.go:27-39`](../../internal/auth/oidc.go)). The proof is
[`oidc_ssrf_test.go`](../../internal/auth/oidc_ssrf_test.go). The control plane
resolves the tenant row first, then falls back
([`auth.go:209-251`](../../internal/control/auth.go)):

- An absent or explicitly disabled row uses the deployment IdP.
- A present, enabled row that is invalid, unreadable or undecryptable refuses
  login with 503. It never falls back to another IdP.
- With neither configured, login answers "SSO is not configured".

A sovereign deployment's in-network IdP therefore belongs in the deployment
configuration. Startup rejects configured deployment issuer and redirect URLs
that are not absolute HTTPS URLs, or that contain credentials or a fragment. A private
or loopback HTTPS issuer is allowed when the operator supplies its trust
anchor; tenant-configured IdPs keep the stricter address guard. Discovery and
the remaining login checks still run when someone logs in.

The tenant IdP's client secret is write-only. `GET /v1/identity/settings` returns
`client_secret_configured` and never the secret. An update with an empty
`client_secret` keeps the stored one, except that changing the issuer requires
the secret again, and creating a row requires one
([`tenantidpapi.go:46-135`](../../internal/control/tenantidpapi.go)). The secret is
sealed with [envelope encryption](../glossary.md#envelope-encryption) bound to
the tenant, so `PROBECTL_ENVELOPE_KEY` (or the configured key provider) must be
set; a write otherwise answers 503. The mechanics are in
[Configuration](../configuration.md#sso--rbac).

```sh
probectl identity settings
probectl identity set-settings --body-file idp.json   # a 0600 file; see GET for the fields
```

## Logins across tenants

- The `probectl_oauth_tenant` cookie selects the tenant, and so the provider, at the
  callback ([`auth.go:831-837`](../../internal/control/auth.go)).
- The provider cache is keyed by tenant and by a fingerprint of the resolved
  configuration, so a changed tenant IdP row builds a new provider
  ([`auth.go:176-196`](../../internal/control/auth.go)).
- The account lookup runs inside `tenancy.InTenant`, scoped by
  [RLS](../glossary.md#rls) ([`auth.go:910-937`](../../internal/control/auth.go)).
- In a profile other than `single`, a deployment-IdP identity needs an account
  already created in that tenant (see
  [How a login is matched to an account](#how-a-login-is-matched-to-an-account)).
- The callback refuses a changed host mapping with 401
  ([`auth.go:899-907`](../../internal/control/auth.go),
  [`auth.go:1031-1044`](../../internal/control/auth.go)).

## Trust and TLS

The control plane verifies the IdP's TLS certificate. No code path sets
`InsecureSkipVerify` for the IdP, and the client enforces TLS 1.2 or later with
[AEAD](../glossary.md#aead) cipher suites only ([`tls.go:38-53`](../../internal/crypto/tls.go)).

For a private [CA](../glossary.md#ca), set `PROBECTL_OIDC_CA_FILE` to a PEM bundle
([Configuration](../configuration.md)). The bundle replaces the system roots for
the deployment IdP connection only. A missing or certificate-less bundle refuses
startup ([`config.go:2105-2108`](../../internal/config/config.go),
[`tls.go:110-126`](../../internal/crypto/tls.go)). A tenant IdP never uses this
key ([`oidc.go:55-65`](../../internal/auth/oidc.go)).

Without the key, the system trust store applies. On Linux, `SSL_CERT_FILE` points
Go at a bundle and the system certificate directories still load, so public
endpoints stay verifiable. The shipped compose files use that route
([`dex-demo.yml:22-26`](../../deploy/compose/dex-demo.yml)), and the [Helm](../glossary.md#helm) chart
exposes it as `control.trustBundle.existingConfigMap`
([Helm README](../../deploy/helm/README.md#private-ca-for-the-identity-provider-database-siem-or-cmdb)).
The Helm chart has no value for `PROBECTL_OIDC_CA_FILE` itself.

Trusting a private CA extends the list of who may vouch for the IdP. Skipping
verification would accept anyone, and probectl has no switch for it.

## Run Dex

The repository carries one self-hosted IdP setup: Dex, pinned by digest. It is for
tests and demos, not for a production directory.

| File | What it is |
| --- | --- |
| [`deploy/compose/dex-demo.yml`](../../deploy/compose/dex-demo.yml) | The Compose overlay for the quickstart stack. A browser reaches the issuer at `https://localhost:5556/dex`. The control plane connects to the Dex container for the same address (`PROBECTL_OIDC_CONNECT_ADDR`), and checks the same certificate. |
| [`deploy/compose/dex-demo.yaml`](../../deploy/compose/dex-demo.yaml) | The Dex server configuration template, rendered by gomplate at start. It sets the issuer, sqlite storage, the TLS certificate paths, the static client `probectl-demo` and one static password user ([lines 1-47](../../deploy/compose/dex-demo.yaml)). |
| [`deploy/compose/eval-sso.yml`](../../deploy/compose/eval-sso.yml) | The overlay for the evaluation stack. Besides Dex it turns dev auth off, sets `PROBECTL_AUTH_MODE=session`, requires `PROBECTL_SESSION_HMAC_KEY`, takes an envelope key from `PROBECTL_EVAL_ENVELOPE_KEY` when you set one, and publishes the UI and Dex ports on `127.0.0.1` only. `PROBECTL_EVAL_UI_PORT` and `PROBECTL_EVAL_DEX_PORT` change the ports ([lines 54-115](../../deploy/compose/eval-sso.yml)). |
| [`scripts/ci_dex.sh`](../../scripts/ci_dex.sh) | Starts Dex under a throwaway CA for the integration tests. |

The Compose README has the walkthrough
([Compose README](../../deploy/compose/README.md#local-demo-login-dex-overlay)). The
header of `dex-demo.yml` says to bring the stack up as a whole, with `make
compose-prod-up` or `docker compose ... up -d` and no service name, because `up -d
control` alone leaves Dex attached to a deleted network namespace and every login
fails ([`dex-demo.yml:7-11`](../../deploy/compose/dex-demo.yml)). The command below
follows that header. The Compose README's command names `dex control`, which also
recreates both services.

```sh
export DEX_CLIENT_SECRET="$(openssl rand -hex 32)"
export DEX_DEMO_PASSWORD='<generate a demo-only password>'
export DEX_DEMO_PASSWORD_HASH="$(htpasswd -bnBC 12 demo "$DEX_DEMO_PASSWORD" | cut -d: -f2)"
docker compose -f deploy/compose/probectl.yml -f deploy/compose/dex-demo.yml up -d
```

The overlay sets the four keys on the control container
([`dex-demo.yml:19-27`](../../deploy/compose/dex-demo.yml)):

```sh
PROBECTL_OIDC_ISSUER=https://localhost:5556/dex
PROBECTL_OIDC_CLIENT_ID=probectl-demo
PROBECTL_OIDC_CLIENT_SECRET=$DEX_CLIENT_SECRET
PROBECTL_OIDC_REDIRECT_URL=https://localhost:8443/auth/callback
```

For a [Kubernetes](../glossary.md#kubernetes) install, set the chart's `oidc.issuer`, `oidc.clientId`,
`oidc.clientSecret` and `oidc.redirectUrl`
([`values.yaml:230-235`](../../deploy/helm/probectl/values.yaml)). The chart stores
the secret in its Secret ([`secret.yaml:51-52`](../../deploy/helm/probectl/templates/secret.yaml)).
The repository holds no production Dex manifest and no setup for any other IdP.
Dex's own documentation covers its connectors and storage.

### The real-IdP proof

[`TestSSOWithARealIdPRealStack`](../../internal/control/sso_real_idp_integration_test.go)
(build tag `integration`) runs this page's flow against Dex started by
`scripts/ci_dex.sh`. It uses the deployment IdP with its CA in
`PROBECTL_OIDC_CA_FILE`, signs in through a real browser, checks role grants and
revokes on a live session, checks that one tenant's identity is refused by the
other, and checks that a tenant IdP pointed at the private-address Dex is refused.
This page shows no output from it, because the test needs Docker and Chromium.

## Return to the tenant after session expiry

The tenant console keeps a `login_tenant=<tenant UUID>` hint in its URL for
non-default tenants. The signed-in `/v1/me` response sets and corrects it on
navigation ([`TenantLoginHint.tsx`](../../web/src/auth/TenantLoginHint.tsx)). It
survives reloads and can be bookmarked. The code uses no `localStorage`,
`sessionStorage` or extra cookie, and filters and fragment links stay.

On session expiry the console validates the hint as a UUID and sends the browser
to `/auth/login?tenant=<UUID>` ([`client.ts:182-196`](../../web/src/api/client.ts)).
The hint only selects the login destination. It never changes an [API](../glossary.md#api) request's
tenant, grants access, or replaces session authentication. A URL without a valid
hint uses the default tenant's login. The cases are in
[`tenant-login-hint.test.tsx`](../../web/src/test/tenant-login-hint.test.tsx).

## Failure modes

| Symptom | Cause | Code |
| --- | --- | --- |
| Login answers 503 "SSO is not configured" | No tenant row and no `PROBECTL_OIDC_*` value | [`auth.go:236-238`](../../internal/control/auth.go) |
| 503 "deployment SSO configuration is invalid" | Empty client id or secret, or a non-HTTPS issuer or redirect URL | [`auth.go:259-297`](../../internal/control/auth.go) |
| 503 "tenant SSO provider is unavailable" | Discovery failed: unreachable IdP, untrusted certificate, or (tenant IdP) a private address | [`auth.go:168-191`](../../internal/control/auth.go) |
| 400 "invalid oauth state" | State cookie missing or different; often a callback on a different host than the login | [`auth.go:823-830`](../../internal/control/auth.go) |
| 401 "sso exchange failed" | The IdP refused the code exchange or the ID token failed verification (signature, issuer, audience, expiry) | [`auth.go:854-859`](../../internal/control/auth.go) |
| 401 "missing PKCE code verifier" | The PKCE cookie expired (10 minutes) or was already used | [`auth.go:847-850`](../../internal/control/auth.go) |
| 401 "identity provider returned no email" | The ID token has no `email` | [`auth.go:860-863`](../../internal/control/auth.go) |
| 401 "oidc nonce mismatch" | Replayed or substituted token, or a missing nonce cookie | [`auth.go:867-874`](../../internal/control/auth.go) |
| 401 "sso identity binding refused" | Unverified email, or the email belongs to another subject | [`auth.go:939-944`](../../internal/control/auth.go) |
| 403 "identity is not provisioned in this tenant" | No account, and first-login provisioning is not allowed for this profile and IdP | [`auth.go:948-954`](../../internal/control/auth.go) |
| 401 "account is not active" | The account is deactivated | [`auth.go:973`](../../internal/control/auth.go) |
| 403 "multi-factor authentication required" | `PROBECTL_REQUIRE_MFA` is set and the session has no `mfa` flag | [`auth.go:654-659`](../../internal/control/auth.go) |
| Rate-limited answer "account temporarily locked" | The per-account throttle after repeated failures; it applies even after a good IdP exchange | [`auth.go:876-880`](../../internal/control/auth.go), [`authlimit.go:155-162`](../../internal/control/authlimit.go) |
| Logged in but nothing visible | A new account has no roles; grant one by SCIM or by an admin | [`auth.go:955-957`](../../internal/control/auth.go) |

## Configuration keys

All keys live in [Configuration](../configuration.md); this page does not restate
their defaults.

| Key | Role here |
| --- | --- |
| `PROBECTL_AUTH_MODE` | Must be `session` for OIDC login. |
| `PROBECTL_OIDC_ISSUER`, `PROBECTL_OIDC_CLIENT_ID`, `PROBECTL_OIDC_CLIENT_SECRET`, `PROBECTL_OIDC_REDIRECT_URL` | The deployment IdP. |
| `PROBECTL_OIDC_CA_FILE` | Private CA for the deployment IdP. |
| `PROBECTL_SESSION_HMAC_KEY` | Required whenever `PROBECTL_AUTH_MODE` is `session`, with or without OIDC ([`config.go:1681`](../../internal/config/config.go), [`config.go:2302-2313`](../../internal/config/config.go)). `session` is the default mode ([`config.go:1444`](../../internal/config/config.go)). |
| `PROBECTL_DEPLOYMENT_PROFILE` | Decides whether the deployment IdP may create accounts. |
| `PROBECTL_REQUIRE_MFA` | Refuses every authenticated request from a session without the `mfa` flag, including routes that need no permission ([`auth.go:654-659`](../../internal/control/auth.go)). |
| `PROBECTL_ENVELOPE_KEY` | Seals a tenant IdP's client secret. |
