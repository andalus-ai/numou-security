-- Capability bearer secrets are non-recoverable. Persist only versioned keyed HMAC digests.
CREATE TABLE IF NOT EXISTS security_capability_credentials (
    credential_reference UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    purpose VARCHAR(64) NOT NULL,
    resource_type VARCHAR(64) NOT NULL,
    resource_id VARCHAR(256) NOT NULL,
    key_version INTEGER NOT NULL CHECK (key_version > 0),
    secret_digest BYTEA NOT NULL CHECK (octet_length(secret_digest) = 32),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT uq_capability_credential_digest UNIQUE (key_version, secret_digest),
    CONSTRAINT ck_capability_credential_expiry CHECK (expires_at > created_at),
    CONSTRAINT ck_capability_credential_revocation CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);
CREATE INDEX IF NOT EXISTS ix_capability_credential_scope
    ON security_capability_credentials (tenant_id, purpose, resource_type, resource_id, expires_at)
    WHERE revoked_at IS NULL;
