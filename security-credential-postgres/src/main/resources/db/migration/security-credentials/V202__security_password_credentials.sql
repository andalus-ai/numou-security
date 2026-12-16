-- Security owns password credential data; subject_id is an opaque Identity UUID.
CREATE TABLE IF NOT EXISTS security_password_credentials (
    subject_id UUID PRIMARY KEY,
    password_hash VARCHAR(512) NOT NULL,
    version BIGINT NOT NULL DEFAULT 0 CHECK (version >= 0),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT ck_security_password_credential_timestamps CHECK (updated_at >= created_at)
);

-- Backfill legacy hashes before Identity removes identity_users.password_hash.
-- The migration is deliberately idempotent for controlled rollout/retry.
INSERT INTO security_password_credentials (subject_id, password_hash, version, created_at, updated_at)
SELECT id, password_hash, 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP
  FROM identity_users
 WHERE password_hash IS NOT NULL
ON CONFLICT (subject_id) DO NOTHING;
