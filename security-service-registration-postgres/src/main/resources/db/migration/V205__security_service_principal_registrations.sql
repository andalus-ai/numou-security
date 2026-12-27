-- Security-owned workload registration. Tenant/principal uniqueness is enforced by PostgreSQL.
CREATE TABLE IF NOT EXISTS security_service_registration (
    registration_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    principal_id UUID NOT NULL,
    service_name VARCHAR(128) NOT NULL,
    issuer VARCHAR(256) NOT NULL,
    status VARCHAR(16) NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    effective_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    version BIGINT NOT NULL CHECK (version >= 0),
    CONSTRAINT uq_security_service_registration_tenant_principal UNIQUE (tenant_id, principal_id),
    CONSTRAINT uq_security_service_registration_tenant_id UNIQUE (tenant_id, registration_id),
    CONSTRAINT ck_security_service_registration_expiry
        CHECK (expires_at IS NULL OR (expires_at > effective_at AND expires_at > created_at)),
    CONSTRAINT ck_security_service_registration_revocation
        CHECK ((status = 'REVOKED' AND revoked_at IS NOT NULL AND revoked_at >= created_at AND revoked_at <= updated_at)
            OR (status <> 'REVOKED' AND revoked_at IS NULL))
);

CREATE INDEX IF NOT EXISTS ix_security_service_registration_active
    ON security_service_registration (tenant_id, status, effective_at, expires_at);

CREATE TABLE IF NOT EXISTS security_service_registration_audience (
    tenant_id UUID NOT NULL,
    registration_id UUID NOT NULL,
    audience VARCHAR(256) NOT NULL,
    PRIMARY KEY (tenant_id, registration_id, audience),
    FOREIGN KEY (tenant_id, registration_id)
        REFERENCES security_service_registration (tenant_id, registration_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS security_service_registration_capability (
    tenant_id UUID NOT NULL,
    registration_id UUID NOT NULL,
    required_scope VARCHAR(128) NOT NULL,
    action VARCHAR(16) NOT NULL CHECK (action IN ('CREATE', 'READ', 'UPDATE', 'DELETE', 'PERFORM')),
    resource_type VARCHAR(128) NOT NULL,
    PRIMARY KEY (tenant_id, registration_id, required_scope, action, resource_type),
    FOREIGN KEY (tenant_id, registration_id)
        REFERENCES security_service_registration (tenant_id, registration_id) ON DELETE RESTRICT
);

-- Transactional metadata-only outbox. The event references the committed aggregate version;
-- credentials, tokens and secret material must never be placed in this table.
CREATE TABLE IF NOT EXISTS security_service_registration_outbox (
    event_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    registration_id UUID NOT NULL,
    principal_id UUID NOT NULL,
    aggregate_version BIGINT NOT NULL CHECK (aggregate_version >= 0),
    event_type VARCHAR(32) NOT NULL CHECK (event_type IN ('REGISTERED', 'UPDATED', 'SUSPENDED', 'ACTIVATED', 'REVOKED')),
    occurred_at TIMESTAMPTZ NOT NULL,
    published_at TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_error VARCHAR(2000),
    FOREIGN KEY (tenant_id, registration_id)
        REFERENCES security_service_registration (tenant_id, registration_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS ix_security_service_registration_outbox_due
    ON security_service_registration_outbox (next_attempt_at, occurred_at)
    WHERE published_at IS NULL;

-- Defence in depth: all adapter statements also carry tenant predicates.
ALTER TABLE security_service_registration ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_service_registration FORCE ROW LEVEL SECURITY;
ALTER TABLE security_service_registration_audience ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_service_registration_audience FORCE ROW LEVEL SECURITY;
ALTER TABLE security_service_registration_capability ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_service_registration_capability FORCE ROW LEVEL SECURITY;
ALTER TABLE security_service_registration_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_service_registration_outbox FORCE ROW LEVEL SECURITY;

CREATE POLICY security_service_registration_tenant ON security_service_registration
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY security_service_registration_audience_tenant ON security_service_registration_audience
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY security_service_registration_capability_tenant ON security_service_registration_capability
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY security_service_registration_outbox_tenant ON security_service_registration_outbox
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
