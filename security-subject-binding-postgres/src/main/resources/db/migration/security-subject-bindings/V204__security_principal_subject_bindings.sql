CREATE TABLE IF NOT EXISTS security_principal_subject_bindings (
    binding_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    principal_id UUID NOT NULL,
    subject_id UUID NOT NULL,
    subject_type VARCHAR(24) NOT NULL CHECK (subject_type IN ('person', 'organization')),
    verification_reference VARCHAR(256) NOT NULL,
    verified_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    version BIGINT NOT NULL DEFAULT 0 CHECK (version >= 0),
    CONSTRAINT ck_subject_binding_verification_time CHECK (verified_at <= created_at),
    CONSTRAINT ck_subject_binding_revocation_time CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

-- A principal may re-establish a previously revoked association, but only one active
-- association for the exact tenant/principal/subject tuple may exist at a time.
CREATE UNIQUE INDEX IF NOT EXISTS uq_subject_binding_active_tuple
    ON security_principal_subject_bindings (tenant_id, principal_id, subject_type, subject_id)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS ix_subject_binding_tenant_principal
    ON security_principal_subject_bindings (tenant_id, principal_id, created_at DESC);

CREATE INDEX IF NOT EXISTS ix_subject_binding_tenant_subject
    ON security_principal_subject_bindings (tenant_id, subject_type, subject_id)
    WHERE revoked_at IS NULL;

-- Append-only evidence is committed atomically with the binding mutation.
CREATE TABLE IF NOT EXISTS security_subject_binding_audit (
    event_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    principal_id UUID NOT NULL,
    binding_id UUID NOT NULL,
    action VARCHAR(64) NOT NULL CHECK (action IN ('SUBJECT_BINDING_CREATED', 'SUBJECT_BINDING_REVOKED')),
    occurred_at TIMESTAMPTZ NOT NULL,
    evidence_reference VARCHAR(256) NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_subject_binding_audit_tenant_binding
    ON security_subject_binding_audit (tenant_id, binding_id, occurred_at);

CREATE TABLE IF NOT EXISTS security_subject_binding_outbox (
    event_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    aggregate_id UUID NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    payload JSONB NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    published_at TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error VARCHAR(200)
);
CREATE INDEX IF NOT EXISTS ix_subject_binding_outbox_pending
    ON security_subject_binding_outbox (occurred_at, event_id)
    WHERE published_at IS NULL;


-- Audit evidence is append-only at the database boundary as well as the application API.
CREATE OR REPLACE FUNCTION reject_subject_binding_audit_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'security subject binding audit evidence is append-only';
END;
$$;

DROP TRIGGER IF EXISTS trg_subject_binding_audit_no_update ON security_subject_binding_audit;
CREATE TRIGGER trg_subject_binding_audit_no_update
    BEFORE UPDATE OR DELETE ON security_subject_binding_audit
    FOR EACH ROW EXECUTE FUNCTION reject_subject_binding_audit_mutation();
