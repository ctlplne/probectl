-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Hold your own key (FX-48, F34). A hyok key version names a key that stays in
-- the customer's KMS: kms_key_url is its transit key URL (not secret), and
-- byok_ref is the secret reference of the token probectl presents there. Each
-- sealed value carries its own data key, wrapped by that KMS. Destroying the
-- keys clears byok_ref as before; the URL remains as the record of which
-- customer key sealed the data. NOT VALID checks cover new writes at once
-- without scanning existing rows.

ALTER TABLE public.tenant_keys
    ADD COLUMN IF NOT EXISTS kms_key_url text NOT NULL DEFAULT '';

-- lock-ok: replaces a check on the small per-tenant key-chain table.
ALTER TABLE public.tenant_keys DROP CONSTRAINT IF EXISTS tenant_keys_mode_check;
-- lock-ok: additive NOT VALID check on the small per-tenant key-chain table.
ALTER TABLE public.tenant_keys
    ADD CONSTRAINT tenant_keys_mode_check
    CHECK (mode IN ('managed', 'byok', 'hyok')) NOT VALID;

DO $hyok_shape$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid = 'public.tenant_keys'::regclass
                     AND conname = 'tenant_keys_hyok_shape_check') THEN
        -- lock-ok: additive NOT VALID check on the small key-chain table.
        ALTER TABLE public.tenant_keys
            ADD CONSTRAINT tenant_keys_hyok_shape_check CHECK (
                (mode = 'hyok' OR kms_key_url = '')
                AND (mode <> 'hyok' OR state = 'destroyed' OR (
                    byok_ref <> '' AND octet_length(kms_key_url) BETWEEN 16 AND 512
                    AND kms_key_url LIKE 'https://%'
                    AND kms_key_url !~ '[@?#[:space:]]'))
            ) NOT VALID;
    END IF;
END $hyok_shape$;
