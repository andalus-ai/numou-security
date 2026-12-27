-- Global platform authorization data. Deliberately has no tenant_id and no tenant RLS policy.
-- Access must be restricted by database role and application wiring to the trusted Security boundary.

CREATE TABLE security_platform_grant (
    grant_id UUID PRIMARY KEY,
    principal_id UUID NOT NULL,
    permission VARCHAR(160) NOT NULL CHECK (length(btrim(permission)) > 0),
    resource_type VARCHAR(160) NOT NULL CHECK (length(btrim(resource_type)) > 0),
    resource_id VARCHAR(512) NOT NULL CHECK (length(btrim(resource_id)) > 0),
    valid_from TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    version BIGINT NOT NULL DEFAULT 0 CHECK (version >= 0),
    created_at TIMESTAMPTZ NOT NULL,
    created_by_principal_id UUID NOT NULL,
    created_by_issuer VARCHAR(256) NOT NULL CHECK (length(btrim(created_by_issuer)) > 0),
    created_by_authenticated_at TIMESTAMPTZ NOT NULL,
    created_by_evidence_ref VARCHAR(512) NOT NULL CHECK (length(btrim(created_by_evidence_ref)) > 0),
    creation_reason VARCHAR(2000) NOT NULL CHECK (length(btrim(creation_reason)) > 0),
    CONSTRAINT ck_security_platform_grant_window
        CHECK (valid_until IS NULL OR valid_until > valid_from),
    CONSTRAINT ck_security_platform_grant_revocation
        CHECK (revoked_at IS NULL OR (revoked_at >= created_at AND version > 0))
);

-- The authorization lookup is exact across all four policy dimensions.
CREATE INDEX ix_security_platform_grant_exact_active
    ON security_platform_grant (principal_id, permission, resource_type, resource_id, valid_from, valid_until)
    WHERE revoked_at IS NULL;

CREATE TABLE security_platform_grant_event (
    event_id UUID PRIMARY KEY,
    grant_id UUID NOT NULL REFERENCES security_platform_grant(grant_id) ON DELETE RESTRICT,
    sequence BIGINT NOT NULL CHECK (sequence > 0),
    event_type VARCHAR(16) NOT NULL CHECK (event_type IN ('GRANTED', 'REVOKED')),
    occurred_at TIMESTAMPTZ NOT NULL,
    actor_principal_id UUID NOT NULL,
    actor_issuer VARCHAR(256) NOT NULL CHECK (length(btrim(actor_issuer)) > 0),
    actor_authenticated_at TIMESTAMPTZ NOT NULL,
    actor_evidence_ref VARCHAR(512) NOT NULL CHECK (length(btrim(actor_evidence_ref)) > 0),
    reason VARCHAR(2000) NOT NULL CHECK (length(btrim(reason)) > 0),
    grant_version BIGINT NOT NULL CHECK (grant_version >= 0),
    CONSTRAINT uq_security_platform_grant_event_sequence UNIQUE (grant_id, sequence),
    CONSTRAINT ck_security_platform_grant_event_version
        CHECK ((event_type = 'GRANTED' AND sequence = 1 AND grant_version = 0)
            OR (event_type = 'REVOKED' AND sequence = 2 AND grant_version = 1))
);

CREATE INDEX ix_security_platform_grant_event_history
    ON security_platform_grant_event (grant_id, sequence);

-- Grant identity and policy dimensions are immutable. The only permitted update is
-- one-way revocation with a single optimistic version increment.
CREATE OR REPLACE FUNCTION security_platform_grant_guard_update() RETURNS trigger AS $$
BEGIN
    IF OLD.grant_id IS DISTINCT FROM NEW.grant_id
       OR OLD.principal_id IS DISTINCT FROM NEW.principal_id
       OR OLD.permission IS DISTINCT FROM NEW.permission
       OR OLD.resource_type IS DISTINCT FROM NEW.resource_type
       OR OLD.resource_id IS DISTINCT FROM NEW.resource_id
       OR OLD.valid_from IS DISTINCT FROM NEW.valid_from
       OR OLD.valid_until IS DISTINCT FROM NEW.valid_until
       OR OLD.created_at IS DISTINCT FROM NEW.created_at
       OR OLD.created_by_principal_id IS DISTINCT FROM NEW.created_by_principal_id
       OR OLD.created_by_issuer IS DISTINCT FROM NEW.created_by_issuer
       OR OLD.created_by_authenticated_at IS DISTINCT FROM NEW.created_by_authenticated_at
       OR OLD.created_by_evidence_ref IS DISTINCT FROM NEW.created_by_evidence_ref
       OR OLD.creation_reason IS DISTINCT FROM NEW.creation_reason THEN
        RAISE EXCEPTION 'platform grant policy fields are immutable'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
       OR NEW.version <> OLD.version + 1
       OR NEW.revoked_at < OLD.created_at THEN
        RAISE EXCEPTION 'platform grant permits one-way versioned revocation only'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER security_platform_grant_update_guard
    BEFORE UPDATE ON security_platform_grant
    FOR EACH ROW EXECUTE FUNCTION security_platform_grant_guard_update();

CREATE OR REPLACE FUNCTION security_platform_grant_no_delete() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'platform grants are never physically deleted'
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER security_platform_grant_delete_guard
    BEFORE DELETE ON security_platform_grant
    FOR EACH ROW EXECUTE FUNCTION security_platform_grant_no_delete();

CREATE OR REPLACE FUNCTION security_platform_grant_event_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'platform grant events are append-only'
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER security_platform_grant_event_no_mutation
    BEFORE UPDATE OR DELETE ON security_platform_grant_event
    FOR EACH ROW EXECUTE FUNCTION security_platform_grant_event_immutable();

CREATE TRIGGER security_platform_grant_event_no_truncate
    BEFORE TRUNCATE ON security_platform_grant_event
    FOR EACH STATEMENT EXECUTE FUNCTION security_platform_grant_event_immutable();

-- Deployment must grant table privileges only to the dedicated Security platform
-- authorization role. Do not grant these tables to tenant application roles.
