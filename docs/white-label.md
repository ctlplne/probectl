# MSP customer branding

> - **Kind:** Reference
> - **What it is:** The rules for per-customer white-label branding: what a [managed service provider](glossary.md#msp) ([MSP](glossary.md#msp)) administrator may set for a customer (name, logo, colors, domain), how probectl validates each field, and the fixed **Powered by probectl** attribution that stays on every branded surface.
> - **Why it exists:** An MSP resells probectl under its customer's name. The customer must see its own brand, the license requires the probectl attribution to stay visible, and a wrong logo, color or hostname must not break the console or leak one [tenant](glossary.md#tenant) into another. This page lists every limit so a provider can set a brand that is accepted the first time.
> - **Use it when:** You set or automate a customer's brand, you plan a customer domain and its certificate, or you must explain to a customer what the badge is and why it cannot be removed.
> - **Read before:** [Provider plane](provider-plane.md), for the provider operator roles and tokens that every brand call needs, and [Editions and licensing](editions.md), for which license opens it.
> - **Read after:** [Provider console](provider-console.md), for the screen where you choose **Brand**, and [Configuration](configuration.md#deployment-theme-and-product-identity), for the deployment-wide theme key.

## Two kinds of branding

probectl has two separate branding features. They share the color validator, the `/branding` response type and the design-token stylesheet ([`branding.go`](../internal/branding/branding.go)). Nothing else is shared.

| | Deployment theme | Per-customer white-label (this page) |
| --- | --- | --- |
| Scope | The whole deployment, every tenant | One tenant |
| Set by | The operator, with `PROBECTL_THEME_OVERRIDES` | An MSP provider administrator, through the provider [API](glossary.md#api) (application programming interface) |
| Can set | Color tokens, three corner radii, three font lists | Display name, PNG (Portable Network Graphics) logo, color tokens, one hostname |
| Edition | Core. The code is in [`internal/branding`](../internal/branding/branding.go) | Commercial. The code is in [`ee/whitelabel`](../ee/whitelabel/brand.go) and [`ee/provider`](../ee/provider/customer_brand.go) |
| Attribution | Not applicable: the name stays `probectl` | **Powered by probectl** beside the customer's name |

The deployment theme is the base. A customer's colors are laid over it, and the
combined palette is validated again. The key and its defaults are documented in
[Configuration](configuration.md#deployment-theme-and-product-identity).

## How it works

1. **The license opens the code.** The [control plane](glossary.md#control-plane) builds the white-label
   store and attaches it only inside the branch that checks the
   `provider_plane` feature ([`ee_attach.go`](../cmd/probectl-control/ee_attach.go),
   `whitelabel.NewStore` and `WithCustomerBranding`). White-label has no feature
   key of its own: it opens with `provider_plane`, which only the MSP tier carries, and a
   non-MSP license cannot add it as an extra ([Editions and licensing](editions.md#explicit-extras)).
   Without the MSP license, Core and Enterprise show the probectl name and mark.
2. **A provider administrator saves a complete brand.** The brand is one JSON
   document. Every save replaces the whole document and carries the revision the
   author last read, so two administrators cannot overwrite each other.
3. **The control plane validates, then stores and audits in one transaction.**
   The store keeps the brand in the `tenant_branding` table, and the provider
   audit event `provider.tenant_brand_replaced` is appended in the same
   transaction ([`customer_brand.go`](../ee/provider/customer_brand.go)).
4. **Every surface asks the store.** The sign-in page, the console, emails,
   PDF (Portable Document Format) and CSV (comma-separated values) reports, and chat or on-call messages read the brand for their
   tenant and add the attribution themselves. The attribution is not a field in
   the document, so no brand can remove or restyle it.

## What a brand may contain

The brand document has four fields: `name`, `logo_data_uri`, `colors` and `domain`
([`brand.go`](../ee/whitelabel/brand.go), `Brand`). The control plane rejects a
request body with any other field, including one that tries to hide or replace
the attribution ([`customer_brand_test.go`](../ee/provider/customer_brand_test.go), cases
`hide attribution`, `replace link` and `change badge color`).

| Field | Limit | Source |
| --- | --- | --- |
| `name` | At most 120 bytes after trimming spaces. Valid UTF-8. No control characters and no invisible format characters (such as a right-to-left override). | [`brand.go`](../ee/whitelabel/brand.go), `Normalize` |
| `logo_data_uri` | An inline `data:image/png;base64,` URI. Strict base64. At most 32 KiB (32,768 bytes) after decoding. The PNG must fully decode, and its width and height must each be 1 to 512 pixels. SVG and every other format are refused. The console draws it at most 80 by 28 pixels. | [`brand.go`](../ee/whitelabel/brand.go), `validLogo`; [`ProductIdentity.module.css`](../web/src/brand/ProductIdentity.module.css) |
| `colors` | At most 64 entries, counted on the merged palette: deployment overrides (including non-color tokens) plus the customer's colors, so a deployment with overrides leaves the customer fewer. Each name must be a color token in the shipped palette. Each value must be a bare HSL (hue, saturation, lightness) triplet such as `28 85% 30%`, optionally with `/ 0.12` alpha. The effective palette (deployment theme plus customer colors) must pass the contrast checks below in both the light and dark theme. | [`branding.go`](../internal/branding/branding.go), `ValidateColorOverrides`; [`contrast.go`](../internal/branding/contrast.go) |
| `domain` | A [DNS](glossary.md#dns) (Domain Name System) hostname. Lower-cased, one trailing dot removed, at most 253 characters, at least two labels, each label 1 to 63 characters of `a-z`, `0-9` and `-` that starts and ends with a letter or digit. The last label may not be all digits or a `0x` hexadecimal value, so IP-address forms are refused. No scheme, port or path. Unique across all customers. Not the shared console's host. | [`brand.go`](../ee/whitelabel/brand.go), `domainName`; [`store.go`](../ee/whitelabel/store.go), `Validate` |

A domain such as `123.customers.example` is accepted, because only the last label is checked
([`brand_test.go`](../ee/whitelabel/brand_test.go)).

### Color checks

A color change is accepted only if every pair below still passes in both shipped
themes ([`contrast.go`](../internal/branding/contrast.go), `buildContrastPairs`).

| Pair | Minimum ratio |
| --- | --- |
| Body text (`--foreground`, `--muted-foreground`) on the background, card, muted and sidebar surfaces | 4.5:1 |
| Label on each filled action or status color (for example `--primary-foreground` on `--primary`) | 4.5:1 |
| Each tone (`--brand-accent`, `--destructive`, the `--status-*` and `--risk-*` tones) as text on every surface, as text on a 12% tint of itself over every surface, and `--muted-foreground` on that tint | 4.5:1 |
| Focus ring, chart series, grid and axis colors on every surface | 3:1 |

The palette is the allowlist: a token name that the shipped palette does not
define is refused. The badge uses its own `--attribution-*` tokens
([`tokens.css`](../web/src/styles/tokens.css)), which the palette does not list, so a brand cannot
recolor it. The browser repeats the same contrast check and ignores a color set
that fails it ([`brand.ts`](../web/src/api/brand.ts), `sanitizeTokenOverrides`), so a set
that passes the server cannot be silently dropped by the page.

### Content Security Policy (CSP)

Every control plane response carries `img-src 'self' data:`
([`middleware.go`](../internal/control/middleware.go), `contentSecurityPolicy`). That is why
an inline PNG logo displays and a remote logo URL is impossible: the document
has no URL field for a logo, and the page may not fetch images from other
origins. The same policy sets `frame-ancestors 'none'`, so a branded console
cannot be framed. The recovery page described under
[Sign-in and attribution](#sign-in-and-attribution) sets its own stricter policy.

## Change a customer's brand

**In the console.** Choose **Brand** beside an active or suspended customer
in the [provider console](provider-console.md). Only a provider `admin` sees the button
([`TenantsCard.tsx`](../ee/web/provider/TenantsCard.tsx)). The editor loads the saved brand and its
revision first, and keeps every field disabled until that load succeeds
([`TenantBrandEditor.tsx`](../ee/web/provider/TenantBrandEditor.tsx)). The name box limits input to 120 characters, and the editor also checks the server's 120 UTF-8 byte limit before submitting. The editor checks only that a logo is a PNG file of at most 32 KiB; only the server checks pixel size. **Main color** sets the color of the buttons, `--primary`, and turns the text on them, `--primary-foreground`, black or white, whichever reads better; one of the two passes the contrast checks on every color. **All colors** takes a complete palette as a JSON object.

**With the API.** Both routes need a provider operator session with the `admin`
role ([`handler.go`](../ee/provider/handler.go)). Reading also writes an audit event,
`provider.tenant_brand_read`.

- `GET /provider/v1/tenants/{id}/brand` returns the brand. The response carries a strong
  `ETag` (entity tag) header that holds the revision. The first revision is `"0"`.
- `PUT /provider/v1/tenants/{id}/brand` replaces the brand. Send the complete
  document and the last `ETag` in `If-Match`.

| Status | Code | When |
| --- | --- | --- |
| 428 | `brand_revision_required` | `If-Match` is missing |
| 400 | validation | `If-Match` is not one quoted number (a `*` is refused), or a field breaks a limit above |
| 409 | `brand_revision_conflict` | The stored revision is not the one you sent |
| 409 | `brand_domain_in_use` | Another customer holds the hostname |
| 415 | unsupported media type | The request uses a form content type |
| 404 | tenant unavailable | `PUT`: the tenant does not exist, or is neither active nor suspended. `GET`: the tenant row does not exist |

Codes and statuses come from [`handler.go`](../ee/provider/handler.go) lines 948 to 955 and from
[`customer_brand_test.go`](../ee/provider/customer_brand_test.go). Writes also fail with a
read-only error when the license is past its grace period
([`service.go`](../ee/provider/service.go), `writable`). The license check runs before the `If-Match` check, so a read-only license refuses a write before any version comparison. The request body is limited to 1 MiB.
Empty fields return the customer to the default presentation and clear the hostname.
Responses carry `Cache-Control: private, no-store`.

**With the CLI.** `probectl provider brand <tenant-id>` returns the brand and its current
`revision`. `probectl provider set-brand <tenant-id> --revision <revision> --body-file <brand.json>`
replaces it. The file holds the complete document that the first command returned
under `brand` ([`generic.go`](../internal/cli/generic.go), `runBrandOperation`). A tenant
named `Northstar` could use this file, which uses only the reserved `example` domain:

```json
{
  "name": "Northstar Networks",
  "domain": "portal.northstar.example",
  "colors": { "--primary": "210 100% 40%", "--primary-foreground": "0 0% 100%" }
}
```

```sh
probectl provider brand "$TENANT_ID"
probectl provider set-brand "$TENANT_ID" --revision 0 --body-file brand.json
```

Run it against a live [provider plane](glossary.md#provider-plane) to see the result. This page shows no response
because none was recorded; the validation behaviour is covered by
[`brand_test.go`](../ee/whitelabel/brand_test.go) and [`customer_brand_test.go`](../ee/provider/customer_brand_test.go).

### Prepare the customer's domain

Do these before you assign the hostname:

1. Point the customer's DNS name at your ingress, and install an [HTTPS](glossary.md#tls) certificate for it.
2. Make the ingress pass the original `Host` header to probectl. The control plane
   reads the request's own host, not `X-Forwarded-Host`
   ([`login_quarantine_test.go`](../internal/control/login_quarantine_test.go)).
3. In the customer's single sign-on ([SSO](glossary.md#sso)) settings, and at the customer's identity provider
   ([IdP](glossary.md#idp)), register `https://<customer-host>/auth/callback`. If the tenant's saved callback
   uses another host, sign-in on the customer host answers 503 with `tenant SSO callback must
   use this customer host` ([`auth.go`](../internal/control/auth.go), `forHost`).
4. Leave `PROBECTL_OIDC_REDIRECT_URL` as the shared console's callback. probectl reserves
   its hostname, and a brand that names it is refused (`brand domain is reserved for the shared
   console`, [`store.go`](../ee/whitelabel/store.go)). [Configuration](configuration.md) owns the key.

For the built-in [Helm](glossary.md#helm) ingress, keep `ingress.host` as the shared console and list customer
domains in `ingress.additionalHosts`. Each entry names a TLS (Transport Layer Security)
Secret in the same namespace. The chart refuses a duplicate host, and refuses
`additionalHosts` together with the `upstream-vhost` annotation, because that annotation
rewrites the `Host` header. The ingress keeps the request hostname and uses the same verified HTTPS backend for every host ([`ingress.yaml`](../deploy/helm/probectl/templates/ingress.yaml)).

```yaml
ingress:
  additionalHosts:
    - host: portal.customer.example
      tlsSecretName: customer-portal-tls
```

## Sign-in and attribution

**Sign-in routing.** Before sign-in, `GET /branding` resolves the request host by exact
match ([`brandingapi.go`](../internal/control/brandingapi.go), `handleBranding`). A host that a
customer owns starts that customer's sign-in: the page shows a **Sign in** button, and the user clicks it to start SSO ([`AuthProvider.tsx`](../web/src/auth/AuthProvider.tsx); [`client.ts`](../web/src/api/client.ts) drops the old `login_tenant` hint on a customer host). The host is a routing hint, never an identity:
the IdP and the session still decide who the user is and which tenant they may use.

| Situation | What happens |
| --- | --- |
| Login on a customer host with `?tenant=` set to a different tenant | 404 `sign-in tenant unavailable on this host` |
| Login on the shared host with `?tenant=` set to a tenant that owns a host | 303 redirect to `https://<customer-host>/ui/` (or `/auth/login` for non-HTML clients), so the OAuth state cookie reaches the callback |
| A console API call on a customer host with credentials from another tenant | 401 `credentials are unavailable on this host` |
| The customer is suspended | The domain stays reserved. The host shows the plain probectl presentation, not the customer's brand |
| The tenant is quarantined | The recovery page shows the registered host's name and the attribution. It sets `color-scheme: light dark`, so it follows the browser's preference, and wraps long names; only the badge colors are fixed. It also uses a stylesheet pinned by hash, and `default-src 'none'`. It shows no logo |
| A signed-in user on a shared host | The authenticated tenant selects the brand |
| A signed-in user on another tenant's host | The default presentation appears |

`GET /branding` answers `private, no-store` and varies by host, cookie and authorization
whenever the white-label store is attached. Without it, Core answers `public, max-age=60`
([`brandingapi.go`](../internal/control/brandingapi.go)). The protected console applies a customer brand only when
the response and `/v1/me` name the same tenant, and shows probectl branding during a session
change until the current tenant's brand is ready ([`BrandProvider.tsx`](../web/src/brand/BrandProvider.tsx)).

**The attribution.** Every customer brand is shown with **Powered by probectl**, linked to
[probectl.com](https://probectl.com). The text, URL and link are constants in
[`branding.go`](../internal/branding/branding.go), line 19 and following. A brand with only a color or only a
domain still carries it ([`brand.go`](../ee/whitelabel/brand.go), `Presentation`).

| Surface | How the attribution appears | Evidence |
| --- | --- | --- |
| Console and sign-in | A badge next to the customer name in the sidebar, in the mobile navigation drawer and in the mobile header. The page title reads `<name> · Powered by probectl`. | [`ProductIdentity.tsx`](../web/src/brand/ProductIdentity.tsx), [`branding.test.tsx`](../web/src/test/branding.test.tsx) |
| Alert and report email | A clickable HTML badge and a plain-text line with the URL | [`mail_brand.go`](../internal/alert/mail_brand.go) |
| PDF report | A link beside the name in the header and in the footer of every page. If the bundled fonts lack a character in the name, the page shows `?` and the text layer keeps the full name | [`pdf.go`](../internal/reporting/pdf.go), [`customer_brand_test.go`](../internal/reporting/customer_brand_test.go) |
| CSV report | The metadata rows `brand`, `powered_by` and `powered_by_url` | [`csv_tables.go`](../internal/reporting/csv_tables.go) |
| Chat, ticket and on-call notifications | A link or text block in each connector's format. This covers on-call test deliveries and notifications recovered after a restart | [`notify`](../internal/notify/chat.go), [`branding_test.go`](../internal/notify/branding_test.go), [`oncallapi_test.go`](../internal/control/oncallapi_test.go) |

On desktop the identity stays in view while the navigation links scroll ([`Sidebar.module.css`](../web/src/shell/Sidebar.module.css)). In the mobile drawer it sits in a header outside the scrolling navigation ([`MobileNavDrawer.tsx`](../web/src/shell/MobileNavDrawer.tsx)). At 720 pixels wide or less it sits above the top-bar controls ([`AppShell.module.css`](../web/src/shell/AppShell.module.css)).

The badge uses fixed probectl colors, independent of the logo, the palette and the
deployment theme. The tenant indicator in the top bar and the separate provider console
are unchanged ([`TopBar.tsx`](../web/src/shell/TopBar.tsx), [`TenantIndicator.tsx`](../web/src/shell/TenantIndicator.tsx)).

Old branding rows start at revision zero and stay inert until a provider administrator saves
an approved brand ([`0265_restore_tenant_branding.sql`](../migrations/0265_restore_tenant_branding.sql)).
See the [Additional Use Grant](../LICENSE) for the attribution condition.
