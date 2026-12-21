# Per-tenant key isolation / BYOK

> - **Kind:** Concept
> - **What it is:** The commercial feature that seals a [tenant](glossary.md#tenant)'s sensitive stored values under that tenant's own encryption key, in one of two modes: **managed** (probectl generates and wraps the key) or **[BYOK](glossary.md#byok)** (bring your own key: the key stays in your secret store and probectl keeps only a reference).
> - **Why it exists:** One deployment-wide key means anyone who holds it can read every tenant's sealed values. A key per tenant limits that reach, and in BYOK mode the customer can revoke access to its own data by revoking the key.
> - **Use it when:** You run a multi-tenant deployment and a tenant needs its own keys, you need to know what destroying a tenant's keys does and does not erase, or you are reviewing where key material lives. The routes, errors and failure-mode tables are under Reference at the end.
> - **Read before:** [Secrets](secrets.md), for secret references and the deployment envelope key that this page builds on.
> - **Read after:** [Tenant offboarding](runbooks/tenant-offboarding.md), for the erase procedure that destroys the keys, and [Hardening](hardening.md#0c-at-rest-encryption--who-encrypts-what), for what else must be encrypted at rest.

## The idea

probectl stores a few sensitive values for each tenant, such as the signing
secret of an [alert](glossary.md#alert) webhook. It never stores them as written. It **seals**
them: it encrypts them with AES-256-GCM (Advanced Encryption Standard in Galois/Counter Mode), an
authenticated-encryption mode: it also detects tampering. It stores the ciphertext.

By default one deployment-wide key, set with `PROBECTL_ENVELOPE_KEY`, seals every
tenant's values ([envelope encryption](glossary.md#envelope-encryption) in
[Secrets](secrets.md#envelope-encryption-at-rest)). With the `byok` license feature, the
[control plane](glossary.md#control-plane) instead seals each tenant's values under that tenant's own
key. Two tenants then hold different keys, and a value sealed for one tenant
cannot be opened with the other's.

The two modes differ in who holds the key:

| Mode | Who holds the tenant key | What probectl stores |
| --- | --- | --- |
| **managed** | probectl. It draws 32 random bytes per tenant and wraps them under the deployment key | The wrapped key, in the `tenant_keys` table |
| **byok** | You. It lives in your **secret store**, the server that holds your secrets (a Vault-compatible server is the one with a real-backend proof; see [Secrets](secrets.md#which-backends-are-supported)) | Only a reference to it, such as `vault:...`, in the same table |

The feature lives under `ee/` and is gated by the `byok` license feature. The
tier table is in [Editions](editions.md); the gate is the `main.go` attach seam
([`ee_attach.go`](../cmd/probectl-control/ee_attach.go)). Without the feature,
the deployment keeps sealing under the deployment key, and the
`/v1/security/keys` routes answer `404`, not a locked-feature error
([`keysapi.go`](../internal/control/keysapi.go)).

## How it works

### One door for sealing

Code that stores a sensitive tenant value calls
[`internal/tenantcrypto`](../internal/tenantcrypto/tenantcrypto.go). It does not
choose a key. The package holds one **primary** sealer for new values and a set
of **openers** for reading. The stored text says which one to use, because every
sealed value begins with a prefix:

| Stored prefix | Sealed by | Read by |
| --- | --- | --- |
| none | Nothing: a plaintext value, written when no key is configured | Returned as is |
| `dv1:` | The deployment key ([`EnvelopeSealer`](../internal/tenantcrypto/tenantcrypto.go)) | The deployment sealer |
| `tk1:<version>:` | The tenant's key chain ([`Keyring`](../ee/tenantkeys/tenantkeys.go)) | The keyring |

When the `byok` feature is licensed, the keyring becomes the primary sealer and
the deployment sealer stays registered as an opener
([`ee_attach.go`](../cmd/probectl-control/ee_attach.go)). Old `dv1:` values keep
opening, and new values seal as `tk1:`. Nothing is migrated.

Four values in the current code seal through this door:

- alert-channel secrets ([`alertrules.go`](../internal/store/alertrules.go));
- the client secret of a tenant's own identity provider
  ([`tenantidp.go`](../internal/store/tenantidp.go));
- the private part of flow snapshots ([`stage.go`](../internal/store/flowsnapshot/stage.go));
- the agent certificate authority's intermediate key
  ([`enroll.go`](../internal/enroll/enroll.go), lines 170, 220 and 378).

The first three are bound to a tenant ID. The fourth is not: its scope is the
literal string `deployment` (`caSealScope`, `enroll.go:58`), and
`tenantcrypto.Seal` hands that scope to whichever primary sealer is installed
([`tenantcrypto.go`](../internal/tenantcrypto/tenantcrypto.go)). The `tenant_id`
column of `tenant_keys` is a `uuid` ([`0030`](../migrations/0030_tenant_keys.sql)).
The keyring path for this non-tenant scope is not covered by a test
*(unverified: this page does not state what the keyring does with it)*.

The bulk telemetry stores are not sealed through this door. Who encrypts
them is in [Hardening](hardening.md#0c-at-rest-encryption--who-encrypts-what).

**Refusal rules.** The package refuses in three cases, and none falls back to another key:

- A value sealed under a tenant key opens only with that key. If the key is
  unreachable or destroyed, the open returns an error
  ([`tenantkeys.go`](../ee/tenantkeys/tenantkeys.go), `Open` and `kekFor`).
- A value with a `dv1:` or `tk1:` prefix and no registered opener returns an
  error instead of being passed on as plaintext
  ([`tenantcrypto.go`](../internal/tenantcrypto/tenantcrypto.go), `Open`).
- While a chain has destroyed rows, the keyring refuses new seals and does not
  provision a fresh version 1 (`ensureActive`). After a completed erase those
  rows are deleted (see [Cryptographic offboarding](#cryptographic-offboarding)),
  and a later seal would try to provision a fresh managed version 1. The
  `tenant_keys` INSERT policy then rejects it while the tenant is offboarding,
  fenced or deleted ([`0276`](../migrations/0276_online_tenant_key_role.sql));
  the keyring returns an error instead of restoring a destroyed key.

### The key chain

Each tenant has a **chain** of key versions in the `tenant_keys` table. One
version is `active` and seals new values. Older versions are `retired`: they
still open the values they sealed, and they seal nothing new. After offboarding
every version is `destroyed`.

```mermaid
flowchart TD
    subgraph managed["managed version"]
        M1["deployment key<br/>(PROBECTL_ENVELOPE_KEY)"]
        M2["tenant key: 32 random bytes,<br/>stored wrapped in tenant_keys"]
        M3["the tenant's sealed values<br/>(tk1:version:...)"]
        M1 -->|wraps| M2 -->|encrypts| M3
    end
    subgraph byok["byok version"]
        B1["your secret store"]
        B2["tenant key: base64 of 32 bytes,<br/>read at every use"]
        B3["the tenant's sealed values<br/>(tk1:version:...)"]
        B1 -->|holds| B2 -->|encrypts| B3
    end
    REF["tenant_keys stores only the reference<br/>(for example vault:...#key)"] -.-> B2
```

In managed mode, `provisionManaged` draws 32 random bytes with
`internal/crypto` and seals them by [envelope encryption](glossary.md#envelope-encryption):
a fresh data key ([DEK](glossary.md#envelope-encryption)) encrypts the tenant key, and the deployment key,
acting as the [KEK](glossary.md#envelope-encryption) (key-encryption key), wraps that DEK
(`encodeSealed` stores the key ID, the wrapped DEK and the ciphertext). It
inserts those bytes as `wrapped_kek`. The first
seal for a tenant creates version 1 this way, so a licensed deployment never
seals a tenant's new value under the shared key (`ensureActive`).

In BYOK mode the control plane reads the material from your secret store each
time it seals or opens, base64-decodes it, and requires exactly 32 bytes
(`kekFor`). It does not store the material.

Every `tk1:` value is encrypted with `crypto.Encrypt`, which is AES-256-GCM.
The **authenticated data** (AAD: text that GCM checks but does not encrypt) is
`tenant:<tenant id>:<caller context>:v<version>` (`sealAAD`). GCM authenticates
that text with the ciphertext. If someone copies
a sealed value into another tenant's row, or to another field of the same
tenant, the open fails.

The wrapped managed key has its own authenticated data,
`tenant-kek:<tenant id>:<version>`, so a wrapped key cannot be moved to another
tenant or version either.

### The key cache

The keyring caches an unwrapped managed key for 30 seconds
(`NewKeyring`, `ttl`). A rotation or a destroy drops the tenant's cache entries
at once, and an expired entry is wiped the next time something asks for it
(`cacheGet`, `purgeTenant`).

A BYOK key is never cached. The keyring resolves the reference on every seal
and every open with `ResolveBytesUncached`, which also skips the resolver's own
lease cache ([`secrets.go`](../internal/secrets/secrets.go)). When you revoke
the key in your secret store, the next seal or open sees it. The cost is one
read from your secret store for each use of a sealed value.

## Turn it on

You need three things.

1. **A license with the `byok` feature.** [Editions](editions.md) lists the
   tiers that include it. The attach seam refuses to start the control plane if
   the feature is licensed and no deployment key is configured, because that
   key wraps the managed tenant keys
   ([`ee_attach.go`](../cmd/probectl-control/ee_attach.go)).
2. **The deployment key.** Set `PROBECTL_ENVELOPE_KEY`, or let the control plane
   load it from the key file as [Secrets](secrets.md#envelope-encryption-at-rest)
   describes. Keep it even when every tenant uses BYOK: it still wraps any
   managed version and opens old `dv1:` values.
3. **A reference namespace for BYOK.** Set `PROBECTL_BYOK_REF_PREFIX`. Until you
   do, the control plane refuses every tenant BYOK reference and logs a warning
   at start. A nonempty prefix must have exactly one `/{tenant}/` path segment
   and end with `/`; invalid prefixes fail startup. Managed rotation is not
   affected. The key, its `{tenant}` token and the full rules are in
   [Configuration](configuration.md#per-tenant-key-isolation--byok-ee).

The prefix exists because a tenant types the reference, and the control plane
resolves it with the deployment's own credentials. The rules `reject`
([`tenantkeys.go`](../ee/tenantkeys/tenantkeys.go)) applies, and the fixed
`422` a refusal returns, are in
[Configuration](configuration.md#per-tenant-key-isolation--byok-ee).

Which secret stores the references can reach is in
[Secrets](secrets.md#which-backends-are-supported). That page says which of
them have a real-backend proof. This page does not repeat the list.

## Running example

Tenant `acme` has slug `acme` and tenant ID `<acme-id>`. Its administrator holds
a role with the `security.keys` permission. The operator sets
`PROBECTL_BYOK_REF_PREFIX=vault:secret/probectl/byok/{tenant}/`. The commands
below use the `probectl` command-line client ([`surfaces.go`](../internal/cli/surfaces.go) lists the `key` commands) against the
tenant's control plane. They show the commands and describe the result, because
they need a licensed deployment with a Vault-compatible store.

**1. Read the chain.** The list is empty until something seals a value. The first
alert-channel secret creates managed version 1.

```sh
probectl key list
```

The reply is `{"items": [...]}`, newest version first. Each item has `version`,
`mode`, `state` and `created_at`, plus `retired_at` or `destroyed_at` when they
apply ([`KeyInfo`](../internal/tenantcrypto/tenantcrypto.go)). The key material
and the reference are never in it.

**2. Store a key in your secret store.** Put 32 random bytes, base64-encoded,
under the field `key` at `secret/probectl/byok/<acme-id>/kek`.

**3. Activate BYOK.**

```sh
probectl key rotate --body '{"mode":"byok","byok_ref":"vault:secret/probectl/byok/<acme-id>/kek#key"}'
```

Before it changes anything, the keyring checks the reference against the prefix
and resolves it. It requires base64 of exactly 32 bytes. A reference that
fails either check is rejected with `422` and the message `byok_ref is not an
allowed secret reference for this tenant`. On success, version 1 becomes
`retired`, version 2 is `active` with mode `byok`, and the reply is version 2's
`KeyInfo`. The control plane writes the change and the `security.key_rotate`
audit event in one transaction.

**4. See the effect.** New alert-channel secrets seal as `tk1:2:...`. Existing
ones stay `tk1:1:...` and keep opening, because version 1 is retired, not
destroyed.

**5. Revoke.** If you remove the control plane's access to the secret, the next
open of a `tk1:2:` value and the next seal both return an error. The shipped
test ([`shipped_openbao_integration_test.go`](../ee/tenantkeys/shipped_openbao_integration_test.go):117-122)
checks that, after the policy change, reading a sealed alert does not return
`200` and creating a new alert does not return `201`. It runs against a real
OpenBao server (a Vault-compatible secret server) when you opt in.
Values under version 1 still open. Restoring access reopens everything, and
the same test checks that too.

## Rotation

`POST /v1/security/keys/rotate` takes `{"mode": "managed"}` or
`{"mode": "byok", "byok_ref": "..."}`. An empty `mode` means `managed`. A
BYOK request without `byok_ref` is rejected
([`keysapi.go`](../internal/control/keysapi.go)).

Rotation does five things in one [Postgres](glossary.md#postgres) transaction
(`RotateAtomic` in [`store.go`](../ee/tenantkeys/store.go)):

1. Takes a Postgres advisory lock for the tenant (a lock the application names
   itself, released when the transaction ends), so two rotations cannot interleave.
2. Reads the highest version, and refuses if the chain is destroyed.
3. Marks the active version `retired`.
4. Inserts the successor as `max + 1`.
5. Appends the `security.key_rotate` [audit](audit.md) event (a record in the
   tenant's audit stream), with the version and mode.

If any step fails, the previous active version stays active. The audit event is
mandatory: if it cannot be written, the rotation does not happen.

There is no re-encryption pass. New values seal under the new version, and old
values keep opening under the version that sealed them. A value moves to the
new key only when something writes it again. Two consequences follow:

- Moving to BYOK does not protect values sealed earlier. They stay under the
  managed version, which is still wrapped under the deployment key.
- A retired BYOK version still needs its reference. If you rotate from BYOK
  back to managed and then revoke the old reference, the values sealed under it
  become unreadable.

### The lockout guard

Activation resolves your reference first, so a reference that does not resolve
never becomes active. After activation, you own the lock. Revoke access or
delete the secret, and the tenant's sealed values and new seals fail. The code
has no recovery path through probectl. Keep your secret store's own backup or
escrow for the key.

## Cryptographic offboarding

Erasing a tenant destroys its keys. The step runs inside the erase procedure,
after the data stores are emptied and before the attestation is written
([`tenantlife.go`](../internal/tenantlife/tenantlife.go), step 6). The
[offboarding runbook](runbooks/tenant-offboarding.md#3-erase-irreversible-verifiable)
has the whole procedure.

For each version that is not yet destroyed, `DestroyAll` sets `state` to
`destroyed`, sets `wrapped_kek` to null, clears `byok_ref` and records the time.
The keyring then drops the tenant's cached keys. From the next call, no value
sealed under that tenant's keys can be opened by this deployment. While destroyed rows exist, the chain also refuses new seals and rotations.

The attestation gets a `tenant_keys` entry with the number of versions
destroyed. If the keyring is not installed, the entry says `no per-tenant
keyring installed (byok feature not licensed)`. If destruction fails, the
erase reports itself incomplete, and you run it again.

When the erase completes, the finalization transaction calls a fixed,
fence-checked function to delete the tenant's `tenant_keys` rows; the provider
role cannot delete those rows directly ([`0274`](../migrations/0274_sensitive_provider_function_boundary.sql),
`eraseProviderRowsTx` in [`tenantlife.go`](../internal/tenantlife/tenantlife.go)).
The real-stack test counts zero `tenant_keys` rows for the erased tenant and
leaves its sibling's chain intact. The rows survive as destroyed, key-free
records only while an erase is incomplete.

### What this does to backups

How far destruction reaches into a backup depends on the mode, and a backup
restored beside a live deployment key is where the difference shows.

- **BYOK.** The tenant key was never inside probectl. A backup holds only the
  reference. Destroy the key in your secret store, and a `tk1:` value sealed
  under it becomes permanently unreadable in every copy, backups included. The
  real-backend test does this with a Postgres copy: after the key was deleted
  in OpenBao, a fresh control process could not open the copied ciphertext,
  and a second tenant with its own key still could.
- **Managed.** The wrapped key sits in `tenant_keys`, and the deployment key
  that wraps it survives offboarding. Destroying the chain nulls the wrapped
  key in the live table. A backup taken earlier still holds it, so a backup
  restored beside the live deployment master (the same key as
  `PROBECTL_ENVELOPE_KEY`) still decrypts. Managed offboarding
  therefore depends on verifiable deletion of the live stores and on your
  backup retention ([Data retention](data-retention.md)), not on crypto-shredding
  backups.
- **Mixed chains and old values.** A chain that moved from managed to BYOK
  still holds a managed version, and values sealed under it fall under the
  managed rule. A value sealed as `dv1:` before the feature was licensed is
  under the deployment key, and destroying tenant keys does not touch it.

## Who can read the key table

State the grants, because key material sits behind them. The original grants
come from [`0030`](../migrations/0030_tenant_keys.sql); [`0274`](../migrations/0274_sensitive_provider_function_boundary.sql)
replaces the provider table policy and grant with fixed functions, and
[`0276`](../migrations/0276_online_tenant_key_role.sql) moves online reads and
writes to a separate login.

| Principal | What it can do on `tenant_keys` |
| --- | --- |
| The tenant's own session | The online key pool assumes `probectl_key_online` in a tenant-scoped transaction. Its [RLS](glossary.md#rls) policies match `tenant_id` and check the shared offboarding write fence before inserts or updates. The table has `FORCE` row security on. |
| `probectl_app` | No raw table grant and cannot assume `probectl_key_online`. It appends the rotation audit event in the same transaction after the online key pool switches roles. |
| `probectl_key_online_login` | Dedicated online pool login with assume-only `probectl_key_online` and `probectl_app` memberships. Its credential lives in the licensed control process because key reads and rotation are online operations. A compromise of this credential can select another tenant by setting the tenant GUC; protect the credential and process as a cross-tenant secret. |
| `probectl_provider` | No raw table grant or permissive policy. A narrow function returns only the requested tenant's active mode; separate functions destroy or erase rows only after an offboarding write fence ([`0274`](../migrations/0274_sensitive_provider_function_boundary.sql)). |
| `probectl_envelope_maintenance` | One-shot login with assume-only `probectl_key_rewrap` membership. It can list managed wrapped KEKs and compare-and-swap an unchanged wrapped value through functions; it cannot read BYOK references or query the table directly. Never mount this credential in the [API](glossary.md#api) process. |

The table lives only in the shared `public` schema. A silo never receives a
copy of it ([`tables.go`](../internal/tenancy/tables.go)).

Ordinary key reads, inserts, retirement and rotation
run in a tenant transaction under `probectl_key_online`, with the table's RLS policy
enforcing the tenant boundary. A request context already bound to another
tenant is refused before the transaction. The write policy shares the erasure
lease until commit and refuses writes after offboarding is fenced. Global managed-key rewrap inventory
runs only under the separate one-shot maintenance login; verified offboarding
uses fenced provider-executable functions. The provider role's grants on other tables are in
[Provider plane](provider-plane.md#the-database-role-holds-no-grant-on-telemetry);
the isolation model is in [Isolation](isolation.md).

Read this as a limit. A compromised envelope-maintenance login can obtain every
managed wrapped KEK through its inventory function; anyone who also holds the
deployment key can unwrap those keys. It cannot obtain BYOK references through
that function. The database owner and migration login retain broader authority.
BYOK material itself is not stored in the database.

## Hold your own key (HYOK)

Hold your own key is a third mode, `hyok`, licensed with BYOK. The key never
leaves the customer's KMS (key management service). Today that is a
transit key in a Vault-compatible KMS: OpenBao or HashiCorp Vault.
probectl generates a fresh 256-bit data key for each sealed value and
encrypts the value with it. It then asks the KMS to wrap that data key, and
stores the wrapped key beside the value. Every read sends the wrapped key back
to the KMS to unwrap; nothing unwrapped is cached. So the customer decides
every read: a disabled key or a revoked token stops reads at once, and a
deleted key makes the values unreadable for good
([`hyok.go`](../ee/tenantkeys/hyok.go)).

To activate it, a tenant administrator rotates with `mode` set to `hyok`:

- `kms_key_url` is the key's URL, `https://kms.example.com/v1/<mount>/keys/<name>`.
- `byok_ref` is the secret reference of a token allowed to encrypt and decrypt
  with that key. It sits under the same per-tenant prefix as a BYOK reference
  (`PROBECTL_BYOK_REF_PREFIX`) and is resolved on every KMS call.

```text
probectl key rotate --body '{"mode":"hyok","kms_key_url":"https://kms.example.com/v1/transit/keys/acme","byok_ref":"vault:secret/probectl/byok/<tenant-id>/kms-token"}'
```

The Admin **Encryption keys** card offers the same choice as **Key mode**, and
its table shows each `hyok` version's key URL.

The KMS address is tenant input, so the operator decides where probectl may
send it. `PROBECTL_HYOK_APPROVED_CIDRS` lists the address ranges a KMS may
resolve to; with none, every `hyok` rotation is refused. The client is pinned:
it checks each resolved address against that list, verifies [TLS](glossary.md#tls) (adding
`PROBECTL_HYOK_CA_FILE` for a private [CA](glossary.md#ca)) and never follows a redirect or a
proxy. Each call is bounded by `PROBECTL_HYOK_TIMEOUT`.

Before a `hyok` version activates, the KMS must wrap a random test key and
unwrap it back. A wrong URL, a token without access or an unreachable KMS
therefore cannot lock the tenant out. Every such refusal returns one fixed
`422`, `kms_key_url is not an approved, usable KMS key for this tenant`. The
reason goes to the server log only. Values sealed under earlier managed or BYOK
versions keep opening with those versions.

The proof runs against a real OpenBao transit engine and the Postgres key chain
([`hyok_openbao_integration_test.go`](../ee/tenantkeys/hyok_openbao_integration_test.go)).
Two tenants each have their own key, and each has a token that can use only
its own key. The test checks four things:

- Tenant B cannot bind tenant A's key.
- Revoking tenant A's token stops A's reads only, and a new token restores
  them.
- Deleting A's key in the KMS makes A's values unreadable while B carries on.
- The key-chain row holds the key URL and token reference, never key
  material.

Because every seal and every read is a round trip to the customer's KMS,
`hyok` costs that latency and depends on the KMS being up. The values it
covers are the ones listed under [One door for sealing](#one-door-for-sealing).
Bulk telemetry is not among them. Destroying a tenant's keys clears the token
reference. The key URL, which is not secret, stays on the destroyed version as
the record of which customer key sealed its data.

## Rotating the deployment key

Rotating `PROBECTL_ENVELOPE_KEY` also touches this table, because managed tenant
keys are wrapped under it. `probectl-control envelope-rewrap` includes
`tenant_keys.wrapped_kek` and never touches BYOK rows
([`rewrap.go`](../ee/tenantkeys/rewrap.go)). The procedure and its verify step are in
[Hardening](hardening.md#0c-at-rest-encryption--who-encrypts-what).

## Limits

- The per-tenant key covers the values listed under
  [One door for sealing](#one-door-for-sealing). Bulk telemetry is covered by
  [Hardening](hardening.md#0c-at-rest-encryption--who-encrypts-what) and by
  verifiable deletion at offboarding.
- The agent certificate authority ([CA](glossary.md#ca)) intermediate key seals under the scope `deployment`, not a tenant
  ID, and the keyring path for that scope has no test *(unverified)*.
- [Hold your own key](#hold-your-own-key-hyok) is offered for a Vault-compatible
  transit KMS only. Other KMS APIs are not yet supported.
- BYOK keys are read on every use. A slow or unavailable secret store slows or
  stops every seal and open for that tenant.
- Rotation does not re-encrypt old values (see [Rotation](#rotation)).

## Reference

### Routes and surfaces

| Surface | What it does |
| --- | --- |
| `GET /v1/security/keys` | Lists the tenant's key chain, newest first. Needs `security.keys`. |
| `POST /v1/security/keys/rotate` | Managed rotation or BYOK activation. Needs `security.keys`. Audited as `security.key_rotate`. |
| `probectl key list`, `probectl key rotate` | The same two routes from the command line ([`surfaces.go`](../internal/cli/surfaces.go)). |
| Admin, **Encryption keys** card | Shows the chain, rotates managed keys and activates BYOK. It renders nothing when the routes answer `404` ([`AdminCards.tsx`](../web/src/routes/admin/AdminCards.tsx)). |

The migration that creates the permission grants it to the `admin` role of the
default tenant ([`0030`](../migrations/0030_tenant_keys.sql)). The full OpenAPI
entries are in [`openapi.json`](../internal/control/openapi.json).

### Errors from rotation

| Status | Cause |
| --- | --- |
| `404` | The `byok` feature is not licensed, so no keyring is installed. |
| `403` with code `license_read_only` | The license is more than 30 days past expiry. Rotation is denied before the keyring is called. The status route and sealing still work, so existing and new values keep using the active key ([`writegate.go`](../internal/tenantcrypto/writegate.go)). |
| `422` | The mode is not `managed` or `byok`, a BYOK request has no reference, the chain is destroyed, or the reference was refused (one fixed message for every refusal reason). |
| `500` | The rotation transaction or its audit append failed. Nothing changed. |

### Failure modes

| What you see | Why | What to do |
| --- | --- | --- |
| Rotation to BYOK returns `422` with `byok_ref is not an allowed secret reference for this tenant` | The prefix is unset, the reference is outside the tenant's namespace, it did not resolve, or it did not decode to 32 bytes | Read the control plane log for the line `byok reference rejected (AUTHZ-10)`. Its `reason` field says which |
| Reads and writes of a sealed value fail after you revoked a BYOK reference | The keyring resolves the reference on every use and cannot | Restore access. Nothing in probectl recovers the key |
| Sealing fails for every tenant on a licensed deployment | `tenant_keys` cannot be read, for example because Postgres is down. The keyring returns `ErrKeyUnavailable` and never uses another key | Restore Postgres. Only code that seals or opens a value is affected |
| Sealed values fail with "no sealer registered for scheme" | The deployment started without the `byok` feature, so no opener for `tk1:` exists | Restore the license. The error is deliberate: the values are not returned as plaintext |
| Sealing for a tenant fails while its chain has destroyed rows | The keyring refuses new seals on a destroyed chain. After a completed erase the rows are deleted, and what happens to a later write is *(unverified)* | Do not write new sealed data for an offboarding tenant |
| The control plane does not start | The `byok` feature is licensed and no deployment key resolves | Set the key (see [Turn it on](#turn-it-on)) |
