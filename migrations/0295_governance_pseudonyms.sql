-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Keyed pseudonyms in redacted exports (FX-48, F34).
--
-- strategies: the tenant's masking method per class, as {"pii": "hash"}. A
-- stored policy could not carry one before, so every tenant got the partial
-- default. '{}' keeps that default; restricted values are always dropped.
--
-- pseudonym_key: the tenant's own random 32-byte key for the hash strategy,
-- sealed through internal/tenantcrypto (the deployment envelope, or the
-- tenant's own key under BYOK). The transaction that first selects hash
-- creates it and nothing replaces it, so a value keeps one token across
-- exports; it goes when the tenant's row goes. '' means no key: a value the
-- policy hashes is then written as [redacted], never as an unkeyed digest.
--
-- Idempotent and expand-only: two defaulted columns, so release N-1 keeps
-- reading and writing every row unchanged.

ALTER TABLE tenant_governance
    ADD COLUMN IF NOT EXISTS strategies jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE tenant_governance
    ADD COLUMN IF NOT EXISTS pseudonym_key text NOT NULL DEFAULT '';
