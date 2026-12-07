# Editions and licensing

> - **Kind:** Reference
> - **What it is:** The rules for how probectl splits into a free core and two commercial tiers (Enterprise and [MSP](glossary.md#msp)): which features each tier opens, how an offline license file is verified and ages, where the code checks it, and which source license covers which directory.
> - **Why it exists:** A buyer, an operator and a contributor all need one place that says what a license file can and cannot do. Without it, tier checks spread through the code, and "no phone-home" stays a promise instead of something you can read in the code.
> - **Use it when:** You are deciding which tier you need, installing or renewing a license file, drilling what happens when a license expires, signing a license, or adding a feature that a license gates.
> - **Read before:** [Tenancy and hard isolation](features/tenancy.md), for the map of [tenants](glossary.md#tenant), isolation, the [provider plane](glossary.md#provider-plane) and branding that editions sit inside.
> - **Read after:** [Plans and metering](pricing.md), for the plan boundary and metering units, and [Install probectl](install.md#install-your-license), for wiring a license file into Docker Compose or [Helm](glossary.md#helm).

probectl is **source-available**. The Business Source License 1.1 (BUSL-1.1)
Additional Use Grant requires preserving the probectl name, logos, and
“Powered by probectl” attribution, and permits production use of the core under
the conditions in [`LICENSE`](../LICENSE). Enterprise and MSP features need a
commercial license. No price list or pricing model is published; commercial
terms are set per agreement.

The one-sentence version: it is one repository with one binary lineage and no
edition branches. The commercial boundary is a license file plus a directory
fence, never a fork. The rest of this page elaborates that sentence, and every
statement carries a link to the file that proves it.

## How it works

Two layers decide what a deployment may do. They are separate on purpose.

| Layer | What it controls | Where it lives |
| --- | --- | --- |
| **Source license** | What you may do with a file once you can read it. It depends only on the directory the file sits in. | [`LICENSE`](../LICENSE), [`LICENSING.md`](../LICENSING.md), the [SPDX](glossary.md#spdx) (Software Package Data Exchange) header of each file |
| **Runtime license** | Which commercial features switch on in a running [control plane](glossary.md#control-plane). It depends only on a signed license file. | [`internal/license`](../internal/license/license.go) |

Removing a runtime check does not change the source license
([`LICENSING.md`](../LICENSING.md), "Commercial source"). Reading a runtime
license file never changes which source license applies.

The runtime path has five steps. Each step names the file that does it.

1. **Load.** At startup the control plane reads the path in
   `PROBECTL_LICENSE_FILE` ([`config.go:1524`](../internal/config/config.go);
   the key and default are in [Configuration](configuration.md)). An empty path
   means the free core ([`license.go:322-325`](../internal/license/license.go)).
2. **Verify.** [`license.Verify`](../internal/license/license.go) decodes the
   file, checks an Ed25519 signature over the exact payload bytes against the
   trusted public keys the binary carries, then validates the claims
   ([`license.go:248-317`](../internal/license/license.go)). Ed25519 is a
   public-key signature scheme: the issuer signs with a private key only the
   issuer holds, and the binary verifies with a public key it carries. The
   `Verify` function decodes JSON and base64 and calls the Ed25519 check in
   `internal/crypto`; it contains no network call
   ([`license.go:248-317`](../internal/license/license.go)), and the loader reads
   one local file ([`license.go:345-360`](../internal/license/license.go)). The
   license package's dependency list does include `net/http`
   (`go list -deps ./internal/license`), so the claim rests on what `Verify`
   and `Load` do, not on the package having no network packages. Verification
   never phones home.
3. **Place on the ladder.** The manager computes a lifecycle state (community,
   active, grace or read-only) from `expires_at` and the clock
   ([`license.go:458-472`](../internal/license/license.go)).
4. **Gate at the seam.** [`attachEE`](../cmd/probectl-control/ee_attach.go)
   asks `lic.Has(feature)` once per commercial feature and builds only the
   features that answer yes ([`ee_attach.go:122-125`](../cmd/probectl-control/ee_attach.go)).
5. **Degrade writes.** Commercial write paths ask a shared write capability
   that re-reads the license state on every call, so a running process turns
   read-only without a restart
   (`Manager.WriteCapability` in [`license.go`](../internal/license/license.go)).

## Tiers and the feature→tier table

The code has exactly one feature-to-tier table: `tierFeatures`
([`license.go:112-123`](../internal/license/license.go)). Nothing else in the
repository repeats it. The three tiers are `core`, `enterprise` and `msp`
([`license.go:51-53`](../internal/license/license.go)).

| Tier | Features it opens | License file needed |
| --- | --- | --- |
| `core` | None. Everything not listed below is core. | No |
| `enterprise` | `fips`, `byok`, `governance`, `remediation`, `ha_support`, `siloed_isolation` | Yes |
| `msp` | The whole Enterprise set, plus `provider_plane` and `metering` | Yes |

MSP is a strict superset of Enterprise. Enterprise never opens `provider_plane`
or `metering`. A test asserts both directions
([`license_test.go:275-300`](../internal/license/license_test.go)).

| Feature key | What it opens | Where the code checks it |
| --- | --- | --- |
| `byok` | Per-tenant [BYOK](glossary.md#byok) (bring your own key) and managed key rotation | [`ee_attach.go:201`](../cmd/probectl-control/ee_attach.go) |
| `governance` | The data-governance policy store and view | [`ee_attach.go:232`](../cmd/probectl-control/ee_attach.go) |
| `remediation` | Guarded remediation (human approval, blast-radius limits) | [`ee_attach.go:254`](../cmd/probectl-control/ee_attach.go) |
| `siloed_isolation` | The silo router and provisioner for siloed and hybrid [tenants](glossary.md#tenant) | [`ee_attach.go:144`](../cmd/probectl-control/ee_attach.go) |
| `provider_plane` | The [provider plane](glossary.md#provider-plane), which includes customer branding | [`ee_attach.go:267`](../cmd/probectl-control/ee_attach.go) |
| `metering` | Per-tenant usage metering, quotas and signed usage export | [`ee_attach.go:71`](../cmd/probectl-control/ee_attach.go), [`ee_attach.go:881`](../cmd/probectl-control/ee_attach.go) |
| `fips` | Names the distribution the [FIPS](glossary.md#fips) build belongs to. Not a runtime check; see [FIPS is gated by the build](#fips-is-gated-by-the-build). | No `Has` call site |
| `ha_support` | A support entitlement, shown as "[HA](glossary.md#ha) support/SLA" (HA is high availability, SLA is service-level agreement; `FeatureDisplayName` in [`license.go`](../internal/license/license.go)). No code path checks it. | No `Has` call site |

A search of the Go sources finds no caller of `FeatureFIPS` or
`FeatureHASupport` outside the tier table, so those two rows grant a label, not
a code path.

**Siloed isolation: a known gap.** The Enterprise tier grants
`siloed_isolation`, and that opens the silo router and provisioner. The only
code in this repository that creates a siloed or hybrid tenant is the provider
plane's `POST /provider/v1/tenants`
([`service.go:681`](../ee/provider/service.go);
route at [`handler.go:112`](../ee/provider/handler.go)). The provider plane is
the MSP-only `provider_plane` feature
([`ee_attach.go:267`](../cmd/probectl-control/ee_attach.go)). The one other
tenant insert in core sets only a slug and a name
([`tenants.go:41`](../internal/store/tenants.go)). An Enterprise-only
deployment therefore has the isolation machinery and no route that creates a
siloed tenant. Without the feature, a siloed request fails with
`siloed/hybrid isolation requires the siloed_isolation license feature`
([`service.go:586-589`](../ee/provider/service.go)). [Tenant isolation
models](isolation.md) states the same limit from the isolation side.

### Deliberately core

These capabilities sound commercial and are not in the tier table, so no
license is needed ([`license.go:108-111`](../internal/license/license.go)):

- Per-tenant data export and verifiable deletion. Full-tenant erasure runs to
  completion on core and Enterprise without the provider plane: the
  investigation-response (IR) crypto-shred step is skipped when no IR key
  material exists ([`tenantlife.go:233-242`](../internal/tenantlife/tenantlife.go);
  procedure in [Tenant offboarding](runbooks/tenant-offboarding.md)).
- Fairness enforcement. The provider-console views of fairness live in `ee/`
  ([`ee_attach.go:345-347`](../cmd/probectl-control/ee_attach.go)).
- Support-bundle generation.

### Explicit extras

A license may carry `features`: extra feature keys on top of its tier set
([`license.go:179`](../internal/license/license.go)). `granted` checks the tier
set first, then these extras
([`license.go:495-512`](../internal/license/license.go)). One rule applies: a
non-MSP license that lists an MSP-only feature fails verification with
`feature "…" is MSP-only` ([`license.go:296-302`](../internal/license/license.go)).
Verification does not check that a listed key names a real feature
([`license.go:296-302`](../internal/license/license.go) tests only the MSP-only
case). The `probectl-license sign -features` flag takes the same
comma-separated list ([`main.go`](../cmd/probectl-license/main.go), `sign`).

## The license file

A license is a small JSON (JavaScript Object Notation) envelope: base64 of the
exact signed payload bytes, plus a detached Ed25519 signature
([`license.go:185-190`](../internal/license/license.go)). probectl signs and
verifies the encoded bytes themselves, so there is no JSON canonicalization
step to disagree about.

The signed claims are ([`license.go:173-181`](../internal/license/license.go)):

| Claim | Meaning |
| --- | --- |
| `v` | Payload version. Only `1` verifies. |
| `id`, `customer` | Free-form identifiers. |
| `tier` | `enterprise` or `msp`. A file with tier `core` or any other value fails. The retired tier name `provider` still verifies and reads as `msp` ([`license.go:57`](../internal/license/license.go), [`license.go:283-285`](../internal/license/license.go)). |
| `pricing_model` | Informational only. It sets no price and grants no feature. `Verify` accepts only `flat` or `consumption` ([`license.go:293-295`](../internal/license/license.go)); when absent, Enterprise reads as `flat` and MSP as `consumption` (`DefaultPricingModel`, [`license.go:161-168`](../internal/license/license.go)). It is not a published pricing model. |
| `features` | Explicit extras (see above). |
| `tenant_band` | The licensed tenant count. `0` or absent means unlimited. |
| `issued_at`, `expires_at` | The validity window. `expires_at` must be after `issued_at`. |

`tenant_band` is enforced when the provider plane creates a tenant: past the
band, creation fails with `tenant_band_exhausted`
([`service.go:596-604`](../ee/provider/service.go),
[`handler.go:921-922`](../ee/provider/handler.go)). It never stops telemetry
that is already running.

Verification rejects the file when any of these hold
([`license.go:248-317`](../internal/license/license.go)):

- no trusted keys are baked into the build;
- the file or its base64 is malformed;
- the signature fails against every trusted key;
- `v` is not `1`, the tier is unknown, or the pricing model is unknown;
- a non-MSP license lists an MSP-only feature;
- the validity window is empty or inverted;
- `issued_at` is more than 24 hours ahead of the verifier's clock
  ([`license.go:64`](../internal/license/license.go),
  [`license.go:312-314`](../internal/license/license.go)), so a post-dated file
  cannot start early.

The loader also reads at most 1 MiB
([`license.go:58`](../internal/license/license.go),
[`license.go:345-360`](../internal/license/license.go)).

### Invalid is a startup error; expired is not

A configured license that is missing, oversized, forged, corrupt or signed by
an untrusted key stops the control plane at startup, because you configured a
license and it cannot be trusted ([`license.go:319-322`](../internal/license/license.go),
[`editionsapi.go:41-44`](../internal/control/editionsapi.go)). An **expired**
license is not an error. It loads, and the ladder below takes over
([`license.go:20-22`](../internal/license/license.go)).

## Trust anchor: build-time only

A binary verifies license files only against the **trust anchors** it carries.
The set is fixed when the binary is linked. No environment variable, config
key or runtime file can add a key, because an operator-supplied public key
would let anyone sign their own license. Two sources feed the set, in this
order ([`keys.go`](../internal/license/keys.go)):

1. **Committed public keys.** Every `internal/license/trusted_keys/*.pub` file
   is compiled in with `go:embed` ([`keys.go:37-38`](../internal/license/keys.go)).
   The repository has one today, `probectl-2026.pub`. To rotate, commit the next
   public key beside the current one. The public key is not a secret, and the
   private signing key never enters the repository
   ([`trusted_keys/README.md:4-15`](../internal/license/trusted_keys/README.md)).
2. **Link-time keys.** `PROBECTL_LICENSE_PUBKEYS_B64` (comma-separated base64
   PEM, Privacy-Enhanced Mail, public keys) is linked into
   `license.builtinPubKeysB64` by the Makefile
   ([`Makefile:56-60`](../Makefile)) and by the Dockerfile build argument
   ([`Dockerfile:78-81`](../deploy/docker/Dockerfile)), and by the release binary
   builder, `scripts/build-release-binaries.sh`
   ([`build-release-binaries.sh:29-31`](../scripts/build-release-binaries.sh);
   [`keys.go:25-26`](../internal/license/keys.go) names all three). The Makefile
   and builder read the variable `PROBECTL_LICENSE_PUBKEYS_B64`; the Docker
   argument is `LICENSE_PUBKEYS_B64`.

Only the binaries that verify licenses carry the anchors: `probectl-control`
and `probectl-license` ([`anchored_binaries.txt`](../internal/license/anchored_binaries.txt)).
Agents and collectors never verify a license. They link `internal/license`
indirectly but never call `TrustedKeys`, so the Go linker drops the anchor from
them; the image build asserts the anchor was linked only for the two listed
binaries (same file, header comment).
A **keyless build** carries no key. It runs as the free core, and any
configured license file fails startup
([`license.go:249-251`](../internal/license/license.go)). Three surfaces tell
you which case you are in:

- `probectl-control version` prints `license trust anchors: N`
  ([`builders.go:754`](../cmd/probectl-control/builders.go));
- the control plane logs a warning at startup when `N` is `0`
  ([`editionsapi.go:35-40`](../internal/control/editionsapi.go));
- `GET /v1/editions` reports `trust_anchors`
  ([`license.go:577`](../internal/license/license.go)).

The release workflow refuses to publish a keyless tree: the
`license-trust-anchor` job runs `scripts/check_license_trust_anchor.sh
--release` ([`release.yml:186`](../.github/workflows/release.yml),
[`check_license_trust_anchor.sh:61`](../scripts/check_license_trust_anchor.sh)).

## Runtime states: the expiry ladder

`PROBECTL_LICENSE_FILE` points the control plane at the file. Compose and Helm
wire it for you; the steps are in [Install probectl](install.md#install-your-license).
Compose takes `PROBECTL_LICENSE_PATH` in `.env` plus the `deploy/compose/license.yml`
overlay, which mounts the file and sets `PROBECTL_LICENSE_FILE`
([`license.yml:20-22`](../deploy/compose/license.yml)). Helm takes
`license.existingSecret`, a Secret holding the license file, and sets the
variable from `license.mountPath` and `license.key`
([`deployment.yaml:180-183`](../deploy/helm/probectl/templates/deployment.yaml)).

The state comes from `expires_at` and the clock
([`license.go:458-472`](../internal/license/license.go)):

| State | When | What happens |
| --- | --- | --- |
| `community` | No license is configured | Tier is `core`. Every gated feature is `off`. |
| `active` | Effective time is before `expires_at` | Granted features are `enabled`. |
| `grace` | From `expires_at` (inclusive) until `expires_at` plus 30 days (`GracePeriod`, [`license.go:194`](../internal/license/license.go)) | Granted features stay `enabled`. The web shell shows a banner with the days left ([`EditionBanner.tsx:35-56`](../web/src/shell/EditionBanner.tsx)). |
| `read_only` | At `expires_at` plus 30 days and after (the code tests `Before`, so the boundary instant itself is read-only; `State`, [`license.go:458-472`](../internal/license/license.go)) | Granted features are `read_only`: they still construct and serve reads, and their write paths return `ErrReadOnly`. |

### What read-only means in the code

Two methods split the question
([`license.go:515-528`](../internal/license/license.go)):

- `Manager.Has(f)` is true in `active`, `grace` and `read_only`. The `Build*`
  seams use it, so a read-only feature is still built and still serves reads.
- `Manager.Mode(f)` returns `enabled`, `read_only` or `off`. Write paths use it
  or the shared write capability.

The write capability returns true in `active` and `grace` only. A missing
capability is false, so it fails closed
(`Manager.WriteCapability` and `WriteCapability.Enabled`,
[`license.go:224-229`](../internal/license/license.go)).

`license.ErrReadOnly` is the error a commercial write returns once the state is
`read_only` ([`license.go:217-220`](../internal/license/license.go)). These
paths return it:

| Path | Returned from | Response to the caller |
| --- | --- | --- |
| Tenant key rotation and BYOK activation | [`writegate.go:36-37`](../internal/tenantcrypto/writegate.go) | `403` ([`keysapi.go:87`](../internal/control/keysapi.go)) |
| Data-governance policy edits (except withdrawing remote-AI consent) | [`writegate.go:50-54`](../internal/govern/writegate.go) | [`governanceapi.go:164`](../internal/control/governanceapi.go) |
| Remediation proposals, approvals, FlowSpec, diversion, routing-transfer review | [`writegate.go`](../internal/remediation/writegate.go) and its siblings | `403`, code `license_read_only` ([`remediationapi.go:196-197`](../internal/control/remediationapi.go)) |
| Inventory discovery from a network management system | [`sync.go:115-128`](../ee/rmm/sync.go), [`nmsimportapi.go:185-186`](../internal/control/nmsimportapi.go) | `403`, code `license_read_only` |
| Provider plane: new tenants and config | `ErrReadOnly` in [`service.go:334-341`](../ee/provider/service.go) | `403`, `license_read_only` ([`handler.go:919-920`](../ee/provider/handler.go)) |

Reads, decryption and telemetry never use `ErrReadOnly`
([`license.go:217-219`](../internal/license/license.go)). Admin → Encryption
keys disables the rotate button in read-only mode and the [API](glossary.md#api) (application programming interface) refuses the write
independently ([`AdminCards.tsx:420-423`](../web/src/routes/admin/AdminCards.tsx),
[`AdminCards.tsx:500`](../web/src/routes/admin/AdminCards.tsx)). The `tenant_band` limit applies only at tenant creation and never stops
telemetry that is already running.

### The ladder resists a rolled-back clock

Offline verification must not mean "trust whatever time the host reports".
Two hardenings apply:

- **Not-before.** A future-dated `issued_at` fails at load, as listed above.
- **Monotonic time anchor.** The control plane records the highest wall-clock
  time it has seen in `.probectl-license-time`, beside the license file
  ([`license.go:71`](../internal/license/license.go)). Effective time is the
  larger of the clock and that mark
  ([`license.go:449-456`](../internal/license/license.go)), so rolling the
  clock back cannot move an expired license from `read_only` to `active`. The
  anchor is best-effort: on a read-only license directory it never persists, and
  a missing or corrupt anchor reads as a first run. A bad anchor never refuses
  a valid license ([`license.go:388-393`](../internal/license/license.go)).

The loaded license and every state change land on the **provider audit
stream** as `license.loaded` and `license.state_changed`
([`licenseaudit.go:26-27`](../internal/control/licenseaudit.go),
[`serve_runtime.go:416-424`](../cmd/probectl-control/serve_runtime.go)).

## Where tier checks live

Tier checks live in `internal/license` and are called only at the `Build*`
seams in `cmd/probectl-control`. They are never in handlers, engines or stores
([`license.go:14-17`](../internal/license/license.go)).

| File | Build tag | Role |
| --- | --- | --- |
| [`main.go`](../cmd/probectl-control/main.go) and [`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go) | none | Load the license with `control.BuildLicense` ([`serve_runtime.go:278`](../cmd/probectl-control/serve_runtime.go)), then call `attachEE` ([`serve_runtime.go:612`](../cmd/probectl-control/serve_runtime.go)) |
| [`ee_attach.go`](../cmd/probectl-control/ee_attach.go) | `!probectl_core` ([line 7](../cmd/probectl-control/ee_attach.go)) | The one place core meets `ee/`: one `lic.Has(...)` block per commercial feature ([lines 71, 144, 201, 232, 254, 267](../cmd/probectl-control/ee_attach.go)) |
| [`ee_attach_core.go`](../cmd/probectl-control/ee_attach_core.go) | `probectl_core` ([line 7](../cmd/probectl-control/ee_attach_core.go)) | A no-op `attachEE` with the same signature |

Unlicensed features are never constructed, so their routes answer `404`
([`ee_attach.go:122-125`](../cmd/probectl-control/ee_attach.go)). A feature may
read `Mode(feature)` itself to degrade its own writes. That is the feature's
behavior, not gating.

## Unlicensed UX

Commercial features are **hidden** when unlicensed. There is no locked
feature and no upgrade prompt. The one exception is **Admin → Editions**,
served by `GET /v1/editions` ([`v1.go:180`](../internal/control/v1.go),
[`editionsapi.go:71-87`](../internal/control/editionsapi.go)). The
`EditionsCard` renders the license state and the whole feature table, with
"Not licensed" for what the file does not grant
([`LifecycleCards.tsx:641-689`](../web/src/routes/admin/LifecycleCards.tsx)).
These places carry the hiding:

- the API answers `404` for an unattached feature (above);
- the provider console route is off the tenant navigation
  ([`surfaces.ts:922-933`](../web/src/surfaces.ts));
- the banner stays invisible unless the state is `grace` or `read_only`
  ([`EditionBanner.tsx:35-36`](../web/src/shell/EditionBanner.tsx));
- the key-management card renders nothing on a `404`
  ([`AdminCards.tsx:413-417`, `:429`](../web/src/routes/admin/AdminCards.tsx)).

## Core-only build and the editions gate

The core-only build uses `-tags probectl_core`. It links the no-op
`ee_attach_core.go` and so no `ee/` package. You can check it directly:

```sh
go list -tags probectl_core -deps ./cmd/probectl-control | grep -c "/ee"
```

At this commit it prints `0`.

`make editions-gate` ([`Makefile:357-361`](../Makefile)) does three things:

1. runs `scripts/check_editions_imports.sh` with `SELFTEST=1`, which plants
   violations and asserts it catches them;
2. builds the core-only package set (everything except `ee/`) with
   `-tags probectl_core`;
3. tests that same set.

The import guard fails on any Go file outside `ee/` that imports `ee/`, except
two allowlisted files: `cmd/probectl-control/ee_attach.go` and the
provider-rewrap integration test
(`cmd/probectl-control/envelope_rewrap_provider_integration_test.go`). Both must
carry `//go:build !probectl_core`
([`check_editions_imports.sh:26-30`](../scripts/check_editions_imports.sh)).
It also checks the license headers: every `ee/` file must be marked
commercial, and no core file may carry the commercial header. The `make`
target also builds and tests every core package, so it is heavy. The import
guard alone is light, and at this commit it printed:

```text
editions-guard self-test: OK (import + license-boundary planted violations detected)
editions guard: OK (core never imports ee/; the attach seam is tagged)
editions license guard: OK (every ee/ file marked commercial; core has no commercial header)
```

## FIPS is gated by the build

`fips` is the one feature with no runtime license check. The FIPS 140-3
([FIPS](glossary.md#fips)) distribution is the build you make with
`make build-fips`, which sets `GOFIPS140` and the `probectl_fips` tag
([`Makefile:97-103`](../Makefile)). The Dockerfile takes the same pair as build
arguments, `GO_TAGS` and `GOFIPS140`
([`Dockerfile:69`](../deploy/docker/Dockerfile) and [`:77`](../deploy/docker/Dockerfile)). A running binary reports
its FIPS posture on `GET /v1/editions` as a status indicator
([`editionsapi.go:80-85`](../internal/control/editionsapi.go)), with the fields
`build_tag`, `module_active`, `enforced`, `module_version` and
`self_test_passed` ([`selftest.go:36-48`](../internal/crypto/selftest.go)). The validation
claim boundary and how to build it are in [Hardening](hardening.md).

## Which image is which

The default image is the core edition. [`Dockerfile:21`](../deploy/docker/Dockerfile)
sets `EDITION=core`, which adds the `probectl_core` tag
([`Dockerfile:116`](../deploy/docker/Dockerfile)) and points the web bundle's
`@ee` import alias at the core stand-in
([`vite.config.ts:47`](../web/vite.config.ts),
[`ProviderConsole.tsx`](../web/src/edition-core/provider/ProviderConsole.tsx)).
The build step fails when the binary's tag does not match its edition
([`Dockerfile:129-130`](../deploy/docker/Dockerfile)). The `ee/` control plane
is a separate image line, `probectl-control-ee`
([`release.yml:253-257`](../.github/workflows/release.yml)), which the
anonymous-pull smoke test lists as a private image
([`release_anonymous_pull_smoke.sh:46`](../scripts/release_anonymous_pull_smoke.sh)).
The release workflow labels the core image `BUSL-1.1` and the `ee/` image
`BUSL-1.1 AND LicenseRef-Probectl-Commercial`
([`release.yml:281`](../.github/workflows/release.yml)). A bare `npm run build`
of the web bundle defaults to the `ee` edition unless
`PROBECTL_WEB_EDITION=core` is set
([`vite.config.ts:14-20`](../web/vite.config.ts)).

## The source licenses

There are three source-license zones, chosen by directory
([`LICENSE`](../LICENSE), [`LICENSING.md`](../LICENSING.md)):

<!-- REUSE-IgnoreStart -->
| Zone | Directories | License | Marker in each file |
| --- | --- | --- | --- |
| Core | Every file outside the top-level `ee/`, `pkg/`, `proto/` and `examples/` directories ([`LICENSE:58-60`](../LICENSE)) | BUSL-1.1 | `SPDX-License-Identifier: BUSL-1.1` ([`license.go:1`](../internal/license/license.go)) |
| Client tree | `pkg/`, `proto/`, `examples/` | MPL-2.0 (Mozilla Public License 2.0) | `SPDX-License-Identifier: MPL-2.0` ([`alert_query_test.go:1`](../pkg/sdk/alert_query_test.go)) |
| Commercial | `ee/` | The separate commercial license, [`ee/LICENSE`](../ee/LICENSE) | `SPDX-License-Identifier: LicenseRef-Probectl-Commercial` ([`service.go:1`](../ee/provider/service.go)) |
<!-- REUSE-IgnoreEnd -->

For the core, the BUSL-1.1 parameters are in [`LICENSE`](../LICENSE): the
Licensor is certctl LLC, and the Change License is MPL-2.0 on a Change Date
four years after each version is published
([`LICENSE:56-80`](../LICENSE)). The Additional Use Grant reads, verbatim
([`LICENSE:62-76`](../LICENSE)):

> Additional Use Grant: You may make production use of the Licensed Work,
> provided that (a) you do not offer the Licensed Work, or
> a product or service whose value derives substantially
> from it, to third parties as a hosted or managed service,
> except that operating the Licensed Work on a customer's
> own deployment as that customer's service provider is
> permitted; (b) you do not embed the Licensed Work in a
> product or service that competes with those offered by
> certctl LLC; (c) you do not move, change, disable, or
> circumvent the license-key functionality in the Licensed
> Work; and (d) you do not remove, alter, or obscure the
> probectl name, logos, or "Powered by probectl" attribution
> that the Licensed Work displays in its user interfaces,
> emails, reports, or notifications. You may display your
> own name and logo alongside them.

In plain words:

- **(a)** You may not sell the core, or something whose value comes mostly from
  it, to other people as a hosted or managed service. The exception: you may run
  it on a customer's own deployment as that customer's service provider.
- **(b)** You may not build the core into a product that competes with
  products certctl LLC offers.
- **(c)** You may not remove or bypass the license-key mechanism.
- **(d)** You must keep the probectl name, logos and “Powered by probectl”
  attribution that the software shows in its screens, emails, reports and
  notifications. You may add your own name and logo next to them.

The BUSL is a source-available license, not an open-source license
([`LICENSING.md`](../LICENSING.md), "Core: BUSL-1.1"). The MPL Exhibit B
notice is not attached to client files ([`LICENSE`](../LICENSE),
[`LICENSING.md`](../LICENSING.md), "Client tree: MPL-2.0"). `ee/LICENSE` is a
draft-for-counsel skeleton, and separately executed agreements control until
counsel publishes final text ([`ee/LICENSE:1-3`](../ee/LICENSE),
[`LICENSING.md`](../LICENSING.md), "Commercial source").

Runtime tiers do not change any source license. Each commercial feature is
also gated at runtime by a signed license ([`LICENSING.md`](../LICENSING.md)).

An [MSP](glossary.md#msp) can set a customer's name, logo, colors and domain
through the provider plane. Every branded surface carries fixed
**Powered by probectl** attribution, and the deployment-wide
`PROBECTL_THEME_OVERRIDES` key is separate. [White-label branding](white-label.md)
is the home for that behavior, and [Plans and metering](pricing.md) is the home
for the plan boundary and metering units.

## The `probectl-license` command

`probectl-license` is the issuer-side tool. It is one of the two binaries that
carry trust anchors ([`anchored_binaries.txt`](../internal/license/anchored_binaries.txt)).
It has four subcommands ([`main.go:47-62`](../cmd/probectl-license/main.go)).
With no subcommand it prints its usage and exits with status 2:

```text
usage: probectl-license <gen-key|sign|verify|inspect> [flags]
```

| Subcommand | What it does |
| --- | --- |
| `gen-key` | Writes a new signing key pair without replacing either existing output. The private key is written with mode `0600`. It prints a link-time `-ldflags` line for the public key. Use new output paths for deliberate rotation. |
| `sign` | Signs a license file from the flags below. The private key must be a regular, non-symlink file with owner-only mode `0400` or `0600`. |
| `verify` | Verifies a file with `-pub <key>`. Without `-pub`, verifies against the anchors baked into this build. |
| `inspect` | Prints the claims **without** verifying them, and says so. |

`probectl-license sign -h` prints the flags (real output at this commit):

```text
Usage of sign:
  -customer string
    	customer name
  -expires string
    	expiry date YYYY-MM-DD (UTC end of day)
  -features string
    	comma-separated explicit extras (bespoke deals)
  -id string
    	license id (default lic_<unix>)
  -issued string
    	issue date YYYY-MM-DD (UTC start of day; default: now) — re-issue with the original date, or mint an already-expired file for a grace/read-only drill
  -key string
    	signing private key (PEM)
  -out string
    	license file output path (default "probectl-license.json")
  -pricing-model string
    	informational pricing model: flat | consumption (default implied by tier)
  -tenant-band int
    	MSP tenant band (0 = unlimited)
  -tier string
    	enterprise | msp
```

`sign` requires `-key`, `-customer`, `-tier` and `-expires`, and it accepts
only the tiers `enterprise` and `msp`
([`main.go:145-150`](../cmd/probectl-license/main.go)).

### Worked example: mint an expired MSP license and read the result

This example uses one made-up license for the customer "Example MSP". It
shows how the CLI and the verifier behave. The file is signed with a
throwaway key, so a real control plane would not trust it. Run from a scratch
directory.

1. Generate a signing pair. The command prints a second line with a base64
   public key to bake into builds; it is omitted here.

   ```sh
   probectl-license gen-key -out-priv signing.key -out-pub signing.pub
   ```

   ```text
   wrote signing.key (PRIVATE — keep offline, never commit) and signing.pub
   ```

2. Sign an MSP license that expired on 1 October 2026:

   ```sh
   probectl-license sign -key signing.key -customer "Example MSP" \
     -id lic_example_0001 -tier msp -tenant-band 25 \
     -issued 2026-01-01 -expires 2026-10-01 -out license.json
   ```

   ```text
   wrote license.json — Example MSP · msp · consumption · issued 2026-01-01T00:00:00Z · expires 2026-10-01T23:59:59Z
   ```

3. Verify it against the public key. An expired file still verifies, because
   expiry is a state and not an error:

   ```sh
   probectl-license verify -file license.json -pub signing.pub
   ```

   ```text
   VALID — Example MSP · msp · consumption · expires 2026-10-01T23:59:59Z (verified against -pub signing.pub)
   ```

4. Read the claims without verifying:

   ```sh
   probectl-license inspect -file license.json
   ```

   ```text
   UNVERIFIED CLAIMS (run `verify` to check the signature):
     id:            lic_example_0001
     customer:      Example MSP
     tier:          msp
     pricing model: consumption
     tenant band:   25
     issued:        2026-01-01T00:00:00Z
     expires:       2026-10-01T23:59:59Z
   ```

5. Ask whether a control plane from this build would accept the file. Without
   `-pub`, `verify` uses the anchors baked into the build. The throwaway key
   is not one of them, so it fails and exits with status 1:

   ```sh
   probectl-license verify -file license.json
   ```

   ```text
   error: license: signature verification failed (forged, corrupted, or signed by an untrusted key)
   ```

The file expired on 1 October 2026. Once effective time passes `expires_at`
plus 30 days, a control plane that trusted the key places it in `read_only`.
The license package tests pin the ladder. This is the real output of the run at
this commit:

```sh
go test -count=1 -v -run 'TestStateLadderAndDegrade|TestLicenseReadOnlyMutationCapabilityTransitionsWithoutRestart|TestTierTableAndExtras|TestCommunityAndLoad' ./internal/license/
```

```text
=== RUN   TestStateLadderAndDegrade
--- PASS: TestStateLadderAndDegrade (0.00s)
=== RUN   TestLicenseReadOnlyMutationCapabilityTransitionsWithoutRestart
--- PASS: TestLicenseReadOnlyMutationCapabilityTransitionsWithoutRestart (0.00s)
=== RUN   TestTierTableAndExtras
--- PASS: TestTierTableAndExtras (0.00s)
=== RUN   TestCommunityAndLoad
--- PASS: TestCommunityAndLoad (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/license	0.334s
```

The `consumption` value in the example output is the informational
`pricing_model` default for the MSP tier. It sets no price and grants nothing.

`TestStateLadderAndDegrade` checks `active`, grace day 1, grace day 29 and
read-only day 31 ([`license_test.go:200-234`](../internal/license/license_test.go)).
`TestLicenseReadOnlyMutationCapabilityTransitionsWithoutRestart` moves the clock
across `expires_at + GracePeriod` and watches the same write capability flip
([`license_test.go:236-262`](../internal/license/license_test.go)).

## Failure modes

| You see | Cause | What to do |
| --- | --- | --- |
| Control plane exits at startup with `license: signature verification failed (forged, corrupted, or signed by an untrusted key)` | The file was signed with a key this build does not carry, or it was edited | Run `probectl-license verify -file <file>` from the same build; get a file signed with an anchored key |
| Startup error `license: no trusted license keys are baked into this build` | A keyless build with a configured license | Use a release build, or link `PROBECTL_LICENSE_PUBKEYS_B64` ([`license.go:249-251`](../internal/license/license.go)) |
| Startup error `license: not yet valid (issued_at … is in the future)` | `issued_at` is more than 24 hours ahead of the clock | Fix the clock, or re-issue with a correct `-issued` |
| `license: feature "provider_plane" is MSP-only` | An Enterprise file lists an MSP-only extra | Issue an `msp` file instead |
| Provider-plane calls return `403 license_read_only` | The license reached 30 days past `expires_at` (`read_only`) | Install a renewed file and restart the control plane |
| Provider-plane calls return `404` | The feature is not in the license, or the build is core-only | Check Admin → Editions |
| `403 tenant_band_exhausted` on tenant creation | Active tenants have reached `tenant_band` | Issue a file with a larger band |
| A siloed tenant request fails with `siloed/hybrid isolation requires the siloed_isolation license feature` | The file does not grant `siloed_isolation` | See the siloed-isolation gap above |

The control plane loads the license once, in `control.BuildLicense` at startup
([`serve_runtime.go:278`](../cmd/probectl-control/serve_runtime.go)), so a renewed
file takes effect on the next start.

## What this is not

- Runtime gating and source licensing are different layers. Removing a feature
  check does not change the commercial license, and license verification never
  phones home ([`LICENSING.md:63-67`](../LICENSING.md)).
- It is not a kill switch. `ErrReadOnly` is never used on read or decrypt paths
  or on telemetry, which stay available
  ([`license.go:217-220`](../internal/license/license.go)).
- It is not final commercial legal text. [`ee/LICENSE`](../ee/LICENSE) is a
  draft for counsel. The core [`LICENSE`](../LICENSE) is final.
  It uses the BUSL-1.1 text with the core's Additional Use Grant, which requires
  preserving the probectl name, logos, and “Powered by probectl” attribution.
  The MPL-2.0 text applies to `pkg/`, `proto/` and `examples/`.
