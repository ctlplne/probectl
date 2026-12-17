# SAML 2.0 sign-in

> - **Kind:** Reference
> - **What it is:** How a [tenant](../glossary.md#tenant) signs its people in through a SAML 2.0 identity provider ([IdP](../glossary.md#idp)) such as Okta, Microsoft Entra ID, ADFS, Google Workspace or Keycloak: turning it on, what the IdP must send, how the sign-in is checked, and what happens when it is refused.
> - **Why it exists:** Many enterprises only offer SAML for [single sign-on (SSO)](../glossary.md#sso). probectl signs a SAML user in through the same account matching, provisioning, audit and session as an OIDC user, so roles and the tenant boundary work the same way.
> - **Use it when:** You connect a tenant to a SAML IdP, or you debug a refused SAML sign-in.
> - **Read before:** [Self-hosted OIDC IdP](self-hosted-idp.md) — how a sign-in is matched to an account, which SAML shares.
> - **Read after:** [SCIM and ABAC](../scim-abac.md) — how people receive roles, which the IdP does not grant.

## What SAML does here

SAML is a second way for one tenant to sign in. A tenant with SAML turned on
signs in only through its SAML IdP: the normal sign-in link
(`/auth/login?tenant=<id>`) sends it there. Every other tenant keeps its OIDC
provider. Sign-in is always started by probectl (SP-initiated); an IdP cannot
start a session on its own.

The IdP vouches for who the person is. It does not grant roles: a first-time
SAML user is created with no roles, as with OIDC, and an admin grants access.

## Turn it on

The [control plane](../glossary.md#control-plane) needs to know its public [HTTPS](../glossary.md#tls) origin, so the IdP can be
told where to send people back. Set `PROBECTL_SAML_BASE_URL`, for example
`https://probectl.example.com`. A tenant on its own branded host uses that
host instead, and needs no setting.

Then, as a tenant admin with the `directory.write` permission:

1. Open **Admin → Identity → SAML sign-in**. It shows this tenant's
   **Entity ID (audience)** and **Assertion consumer service** URL, and links
   the service provider metadata. Register these at your IdP as a new SAML
   application, or give it the metadata URL.
2. Paste the IdP's metadata (XML) into **Identity provider metadata**. It must
   describe one IdP with an HTTPS single sign-on service using the
   HTTP-Redirect binding and a signing certificate, or it is refused.
3. Leave **Sign this tenant in with SAML** ticked and save.

The same is available on the [API](../glossary.md#api) (`GET`, `PUT` and `DELETE /v1/identity/saml`)
and the command line:

```bash
probectl identity saml
probectl identity set-saml --body "$(jq -n --rawfile m idp-metadata.xml '{idp_metadata_xml: $m}')"
probectl identity remove-saml
```

Each change is written to the tenant's audit stream (`identity.saml_update`,
`identity.saml_delete`). Removing SAML sends the tenant back to OIDC.

## What the IdP must send

| What | Requirement |
| --- | --- |
| Signature | The assertion itself must be signed (RSA or ECDSA with [SHA-256](../glossary.md#sha-256) or stronger) by a certificate in the pasted metadata. A signed response around an unsigned assertion is refused. |
| Encryption | Encrypted assertions are not accepted. |
| Subject | A persistent or email-format NameID. A transient NameID changes on every sign-in and cannot identify an account, so it is refused. |
| Email | An email attribute: the one you name, else `email`, `mail`, `emailaddress` or the Microsoft and OID forms, else an email-format NameID. |
| Display name | Optional: the one you name, else `displayName`, `name` or `cn`. |
| Second factor | An `AuthnContextClassRef` showing a second factor (for example `http://schemas.microsoft.com/claims/multipleauthn` or `https://refeds.org/profile/mfa`) marks the session as multi-factor, which `PROBECTL_REQUIRE_MFA` and [ABAC](../glossary.md#rbac-and-abac) can require. |

## How a sign-in is checked

Each tenant is its own service provider: its entity ID and the assertion
consumer service carry the tenant ID in the path
(`/auth/saml/<tenant>/metadata`, `/auth/saml/<tenant>/acs`). An assertion
addressed to one tenant names that tenant's audience and is refused at every
other tenant's consumer service.

When someone signs in:

1. `/auth/saml/<tenant>/login` sends the browser to the IdP with a SAML
   request and sets a short-lived cookie with that request's ID. The cookie is
   `Secure`, `HttpOnly` and `SameSite=None`, because the IdP posts the answer
   back from its own site, and it lasts five minutes.
2. The IdP posts its response to `/auth/saml/<tenant>/acs`. probectl refuses
   it unless the assertion is signed as above, comes from the tenant's IdP, is
   addressed to this tenant, answers the request in the browser's cookie, is
   within its validity window, and has not been used before. Every accepted
   assertion ID is recorded until it expires, on every replica, so a captured
   response cannot sign anyone in a second time.
3. The identity is matched to an account exactly as for OIDC (the IdP's
   entity ID and the NameID are the stable key; see
   [How a login is matched to an account](self-hosted-idp.md#how-a-login-is-matched-to-an-account)),
   the sign-in is audited as `auth.login`, and a session cookie is set.

The consumer service is the one cross-site POST the
cross-site request forgery guard lets through, because it is authenticated by
the signed assertion and the browser's own request, not by a session cookie.

## Failure modes

| What you see | Cause | Fix |
| --- | --- | --- |
| `SAML sign-in needs PROBECTL_SAML_BASE_URL` | No public origin is set and the request is not on a branded host. | Set `PROBECTL_SAML_BASE_URL`. |
| `SAML sign-in is not configured for this tenant` | SAML is off or not set for the tenant. | Turn it on in Admin → Identity. |
| `SAML sign-in refused: the assertion is not signed` | The IdP signs only the response. | Tell the IdP to sign the assertion. |
| `SAML sign-in refused: the IdP sent a transient NameID` | The NameID format is transient. | Send a persistent or email NameID. |
| `SAML sign-in refused: the assertion carries no email address` | No email attribute or email NameID. | Map an email attribute, and name it in the settings if it is unusual. |
| `SAML sign-in refused: no SAML sign-in was started in this browser` | The IdP started the sign-in, or the five-minute request expired. | Start from the probectl sign-in link. |
| `SAML sign-in refused; the control-plane log has the reason` | A signature, audience, time window or replay check failed. | The `saml response refused` log line names the check. |

## Configuration keys

| Key | Meaning |
| --- | --- |
| `PROBECTL_SAML_BASE_URL` | The control plane's public HTTPS origin for SAML service provider URLs. Empty turns SAML off outside branded hosts. |

The proof is `TestSAMLSignInIsTenantBoundSignedAndSingleUse` (real
[PostgreSQL](../glossary.md#postgres) and a real SAML IdP: admin setup through the API, `/auth/login`
hand-off, SP-initiated sign-in to a session, then a replay, another tenant's
consumer service, an unsolicited response and an unsigned assertion all
refused), and the `TestSAML*` tests in
[`saml_test.go`](../../internal/auth/saml_test.go), including a signed
response around an unsigned assertion, which the underlying library alone
would accept.
