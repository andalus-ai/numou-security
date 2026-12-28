-- Global platform identity enrollment. This is neither tenant membership nor authorization grant.
-- Keep the schema inaccessible to tenant application roles; do not enable tenant RLS on global rows.

CREATE TABLE security_platform_principal_enrollment (
    enrollment_id UUID PRIMARY KEY,
    principal_id UUID NOT NULL UNIQUE,
    issuer VARCHAR(512) NOT NULL CHECK (length(btrim(issuer)) > 0),
    subject VARCHAR(512) NOT NULL CHECK (length(btrim(subject)) > 0),
    allowed_audiences TEXT[] NOT NULL CHECK (cardinality(allowed_audiences) > 0),
    required_authentication_strength VARCHAR(128) NOT NULL
        CHECK (length(btrim(required_authentication_strength)) > 0),
    status VARCHAR(16) NOT NULL CHECK (status IN ('PENDING', 'ACTIVE', 'SUSPENDED', 'REVOKED')),
    effective_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ,
    evidence_ref VARCHAR(512) NOT NULL CHECK (length(btrim(evidence_ref)) > 0),
    created_at TIMESTAMPTZ NOT NULL,
    version BIGINT NOT NULL DEFAULT 0 CHECK (version >= 0),
    CONSTRAINT uq_security_platform_enrollment_issuer_subject UNIQUE (issuer, subject),
    CONSTRAINT ck_security_platform_enrollment_expiry
        CHECK (expires_at IS NULL OR expires_at > effective_at)
);

CREATE INDEX ix_security_platform_enrollment_active
    ON security_platform_principal_enrollment (issuer, subject, effective_at, expires_at)
    WHERE status = 'ACTIVE';

CREATE TABLE security_platform_principal_enrollment_event (
    event_id UUID PRIMARY KEY,
    enrollment_id UUID NOT NULL
        REFERENCES security_platform_principal_enrollment(enrollment_id) ON DELETE RESTRICT,
    sequence BIGINT NOT NULL CHECK (sequence > 0),
    event_type VARCHAR(16) NOT NULL
        CHECK (event_type IN ('REGISTERED', 'ACTIVATED', 'SUSPENDED', 'REVOKED')),
    occurred_at TIMESTAMPTZ NOT NULL,
    actor_principal_id UUID,
    actor_issuer VARCHAR(512),
    actor_authenticated_at TIMESTAMPTZ,
    actor_evidence_ref VARCHAR(512),
    evidence_ref VARCHAR(512) NOT NULL CHECK (length(btrim(evidence_ref)) > 0),
    reason VARCHAR(2000) NOT NULL CHECK (length(btrim(reason)) > 0),
    aggregate_version BIGINT NOT NULL CHECK (aggregate_version >= 0),
    CONSTRAINT uq_security_platform_enrollment_event_sequence UNIQUE (enrollment_id, sequence),
    CONSTRAINT ck_security_platform_enrollment_event_actor
        CHECK ((actor_principal_id IS NULL AND actor_issuer IS NULL
                    AND actor_authenticated_at IS NULL AND actor_evidence_ref IS NULL)
            OR (actor_principal_id IS NOT NULL AND actor_issuer IS NOT NULL
                    AND actor_authenticated_at IS NOT NULL AND actor_evidence_ref IS NOT NULL))
);

CREATE TABLE security_platform_enrollment_manifest_import (
    import_id UUID PRIMARY KEY,
    idempotency_key VARCHAR(256) NOT NULL UNIQUE CHECK (length(btrim(idempotency_key)) > 0),
    manifest_sha256 CHAR(64) NOT NULL UNIQUE
        CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    signer_key_id VARCHAR(256) NOT NULL CHECK (length(btrim(signer_key_id)) > 0),
    target_environment VARCHAR(128) NOT NULL CHECK (length(btrim(target_environment)) > 0),
    imported_at TIMESTAMPTZ NOT NULL,
    evidence_ref VARCHAR(512) NOT NULL CHECK (length(btrim(evidence_ref)) > 0),
    imported_enrollment_count INTEGER NOT NULL CHECK (imported_enrollment_count >= 0)
);


CREATE TABLE security_platform_principal_enrollment_audit (
    audit_id UUID PRIMARY KEY,
    enrollment_id UUID NOT NULL
        REFERENCES security_platform_principal_enrollment(enrollment_id) ON DELETE RESTRICT,
    aggregate_version BIGINT NOT NULL CHECK (aggregate_version >= 0),
    action VARCHAR(32) NOT NULL
        CHECK (action IN ('ENROLLMENT_REGISTERED', 'ENROLLMENT_ACTIVATED', 'ENROLLMENT_SUSPENDED', 'ENROLLMENT_REVOKED')),
    actor_principal_id UUID,
    actor_issuer VARCHAR(512),
    actor_authenticated_at TIMESTAMPTZ,
    actor_evidence_ref VARCHAR(512),
    evidence_ref VARCHAR(512) NOT NULL CHECK (length(btrim(evidence_ref)) > 0),
    reason VARCHAR(2000) NOT NULL CHECK (length(btrim(reason)) > 0),
    occurred_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT ck_security_platform_enrollment_audit_actor
        CHECK ((actor_principal_id IS NULL AND actor_issuer IS NULL
                    AND actor_authenticated_at IS NULL AND actor_evidence_ref IS NULL)
            OR (actor_principal_id IS NOT NULL AND actor_issuer IS NOT NULL
                    AND actor_authenticated_at IS NOT NULL AND actor_evidence_ref IS NOT NULL))
);

CREATE TABLE security_platform_principal_enrollment_outbox (
    event_id UUID PRIMARY KEY,
    enrollment_id UUID NOT NULL
        REFERENCES security_platform_principal_enrollment(enrollment_id) ON DELETE RESTRICT,
    aggregate_version BIGINT NOT NULL CHECK (aggregate_version >= 0),
    event_type VARCHAR(16) NOT NULL
        CHECK (event_type IN ('REGISTERED', 'ACTIVATED', 'SUSPENDED', 'REVOKED')),
    occurred_at TIMESTAMPTZ NOT NULL,
    published_at TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_error VARCHAR(2000)
);

CREATE INDEX ix_security_platform_enrollment_outbox_due
    ON security_platform_principal_enrollment_outbox (next_attempt_at, occurred_at)
    WHERE published_at IS NULL;

CREATE OR REPLACE FUNCTION security_platform_enrollment_guard_update() RETURNS trigger AS $$
BEGIN
    IF OLD.enrollment_id IS DISTINCT FROM NEW.enrollment_id
       OR OLD.principal_id IS DISTINCT FROM NEW.principal_id
       OR OLD.issuer IS DISTINCT FROM NEW.issuer
       OR OLD.subject IS DISTINCT FROM NEW.subject
       OR OLD.allowed_audiences IS DISTINCT FROM NEW.allowed_audiences
       OR OLD.required_authentication_strength IS DISTINCT FROM NEW.required_authentication_strength
       OR OLD.effective_at IS DISTINCT FROM NEW.effective_at
       OR OLD.expires_at IS DISTINCT FROM NEW.expires_at
       OR OLD.evidence_ref IS DISTINCT FROM NEW.evidence_ref
       OR OLD.created_at IS DISTINCT FROM NEW.created_at THEN
        RAISE EXCEPTION 'platform enrollment identity and policy are immutable; replace by revocation and re-enrollment'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    IF OLD.status = 'REVOKED'
       OR NEW.version <> OLD.version + 1
       OR NOT (
            (OLD.status = 'PENDING' AND NEW.status IN ('ACTIVE', 'SUSPENDED', 'REVOKED'))
         OR (OLD.status = 'ACTIVE' AND NEW.status IN ('SUSPENDED', 'REVOKED'))
         OR (OLD.status = 'SUSPENDED' AND NEW.status IN ('ACTIVE', 'REVOKED'))
       ) THEN
        RAISE EXCEPTION 'invalid platform enrollment lifecycle transition'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER security_platform_enrollment_update_guard
    BEFORE UPDATE ON security_platform_principal_enrollment
    FOR EACH ROW EXECUTE FUNCTION security_platform_enrollment_guard_update();

CREATE OR REPLACE FUNCTION security_platform_enrollment_no_delete() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'platform enrollments are never physically deleted'
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER security_platform_enrollment_delete_guard
    BEFORE DELETE ON security_platform_principal_enrollment
    FOR EACH ROW EXECUTE FUNCTION security_platform_enrollment_no_delete();

CREATE OR REPLACE FUNCTION security_platform_enrollment_event_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'platform enrollment events are append-only'
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER security_platform_enrollment_event_no_mutation
    BEFORE UPDATE OR DELETE ON security_platform_principal_enrollment_event
    FOR EACH ROW EXECUTE FUNCTION security_platform_enrollment_event_immutable();

CREATE TRIGGER security_platform_enrollment_event_no_truncate
    BEFORE TRUNCATE ON security_platform_principal_enrollment_event
    FOR EACH STATEMENT EXECUTE FUNCTION security_platform_enrollment_event_immutable();

CREATE TRIGGER security_platform_enrollment_audit_no_mutation
    BEFORE UPDATE OR DELETE ON security_platform_principal_enrollment_audit
    FOR EACH ROW EXECUTE FUNCTION security_platform_enrollment_event_immutable();

CREATE TRIGGER security_platform_enrollment_audit_no_truncate
    BEFORE TRUNCATE ON security_platform_principal_enrollment_audit
    FOR EACH STATEMENT EXECUTE FUNCTION security_platform_enrollment_event_immutable();

CREATE TRIGGER security_platform_enrollment_manifest_no_truncate
    BEFORE TRUNCATE ON security_platform_enrollment_manifest_import
    FOR EACH STATEMENT EXECUTE FUNCTION security_platform_enrollment_event_immutable();

CREATE TRIGGER security_platform_enrollment_outbox_no_delete
    BEFORE DELETE ON security_platform_principal_enrollment_outbox
    FOR EACH ROW EXECUTE FUNCTION security_platform_enrollment_event_immutable();

CREATE TRIGGER security_platform_enrollment_manifest_no_mutation
    BEFORE UPDATE OR DELETE ON security_platform_enrollment_manifest_import
    FOR EACH ROW EXECUTE FUNCTION security_platform_enrollment_event_immutable();

-- Deliberately no public write API is introduced by this migration. Deployment
-- must provision separate read and bootstrap-import roles with least privilege.

CREATE TRIGGER security_platform_enrollment_outbox_no_truncate
    BEFORE TRUNCATE ON security_platform_principal_enrollment_outbox
    FOR EACH STATEMENT EXECUTE FUNCTION security_platform_enrollment_event_immutable();
