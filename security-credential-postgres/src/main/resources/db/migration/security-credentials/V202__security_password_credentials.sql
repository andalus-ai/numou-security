-- Security owns password credential data; subject_id is an opaque reference
-- to an Identity subject. This migration is safe for any host application.
CREATE TABLE IF NOT EXISTS security_password_credentials (
    subject_id UUID PRIMARY KEY,
    password_hash VARCHAR(512) NOT NULL,
    version BIGINT NOT NULL DEFAULT 0 CHECK (version >= 0),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT ck_security_password_credential_timestamps CHECK (updated_at >= created_at)
);
