-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- A tenant's SAML 2.0 identity provider (blind test G2): the IdP metadata a
-- tenant admin pasted, which carries the IdP's entity ID, single sign-on URL
-- and signing certificates. Everything here is public by nature (no secret
-- and no private key is stored); sign-in is SP-initiated and the API refuses
-- any assertion that is not itself signed by a certificate in this metadata.
-- Who changed it is in the tenant's audit stream (identity.saml_update).
CREATE TABLE IF NOT EXISTS tenant_saml_settings (
    tenant_id        uuid        PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    idp_metadata_xml text        NOT NULL CHECK (length(idp_metadata_xml) BETWEEN 1 AND 262144),
    idp_entity_id    text        NOT NULL CHECK (length(idp_entity_id) BETWEEN 1 AND 1024),
    email_attribute  text        NOT NULL DEFAULT '' CHECK (length(email_attribute) <= 256),
    name_attribute   text        NOT NULL DEFAULT '' CHECK (length(name_attribute) <= 256),
    enabled          boolean     NOT NULL DEFAULT true,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE tenant_saml_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_saml_settings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON tenant_saml_settings;
CREATE POLICY tenant_isolation ON tenant_saml_settings
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_saml_settings TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON tenant_saml_settings;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON tenant_saml_settings
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE tenant_saml_settings ENABLE ALWAYS TRIGGER tenant_write_fence;

-- Each accepted SAML assertion ID, kept until the assertion expires, so a
-- captured response cannot sign anyone in a second time on any replica.
CREATE TABLE IF NOT EXISTS saml_assertion_uses (
    tenant_id    uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    assertion_id text        NOT NULL CHECK (length(assertion_id) BETWEEN 1 AND 256),
    expires_at   timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, assertion_id)
);

ALTER TABLE saml_assertion_uses ENABLE ROW LEVEL SECURITY;
ALTER TABLE saml_assertion_uses FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON saml_assertion_uses;
CREATE POLICY tenant_isolation ON saml_assertion_uses
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, DELETE ON saml_assertion_uses TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON saml_assertion_uses;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON saml_assertion_uses
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE saml_assertion_uses ENABLE ALWAYS TRIGGER tenant_write_fence;
