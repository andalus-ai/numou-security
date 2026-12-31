-- Two-person control for global platform-principal enrollment lifecycle.
-- Requests and approvals are immutable, separately attributable records.

CREATE TABLE security_platform_enrollment_lifecycle_request (
    request_id UUID PRIMARY KEY,
    enrollment_id UUID NOT NULL REFERENCES security_platform_principal_enrollment(enrollment_id) ON DELETE RESTRICT,
    requested_transition VARCHAR(16) NOT NULL CHECK (requested_transition IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    expected_version BIGINT NOT NULL CHECK (expected_version >= 0),
    requester_principal_id UUID NOT NULL,
    requester_issuer VARCHAR(512) NOT NULL CHECK (length(btrim(requester_issuer)) > 0),
    requester_authenticated_at TIMESTAMPTZ NOT NULL,
    requester_authentication_evidence_ref VARCHAR(512) NOT NULL CHECK (length(btrim(requester_authentication_evidence_ref)) > 0),
    evidence_ref VARCHAR(512) NOT NULL CHECK (length(btrim(evidence_ref)) > 0),
    reason VARCHAR(2000) NOT NULL CHECK (length(btrim(reason)) > 0),
    requested_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX ix_platform_enrollment_lifecycle_request_open
    ON security_platform_enrollment_lifecycle_request (enrollment_id, requested_at DESC);

CREATE TABLE security_platform_enrollment_lifecycle_approval (
    approval_id UUID PRIMARY KEY,
    request_id UUID NOT NULL UNIQUE
        REFERENCES security_platform_enrollment_lifecycle_request(request_id) ON DELETE RESTRICT,
    decision VARCHAR(16) NOT NULL CHECK (decision IN ('APPROVED', 'REJECTED')),
    approver_principal_id UUID NOT NULL,
    approver_issuer VARCHAR(512) NOT NULL CHECK (length(btrim(approver_issuer)) > 0),
    approver_authenticated_at TIMESTAMPTZ NOT NULL,
    approver_authentication_evidence_ref VARCHAR(512) NOT NULL CHECK (length(btrim(approver_authentication_evidence_ref)) > 0),
    evidence_ref VARCHAR(512) NOT NULL CHECK (length(btrim(evidence_ref)) > 0),
    reason VARCHAR(2000) NOT NULL CHECK (length(btrim(reason)) > 0),
    decided_at TIMESTAMPTZ NOT NULL
);

CREATE OR REPLACE FUNCTION security_platform_enrollment_lifecycle_record_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'platform enrollment lifecycle requests and approvals are append-only'
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER security_platform_enrollment_lifecycle_request_no_mutation
    BEFORE UPDATE OR DELETE ON security_platform_enrollment_lifecycle_request
    FOR EACH ROW EXECUTE FUNCTION security_platform_enrollment_lifecycle_record_immutable();

CREATE TRIGGER security_platform_enrollment_lifecycle_request_no_truncate
    BEFORE TRUNCATE ON security_platform_enrollment_lifecycle_request
    FOR EACH STATEMENT EXECUTE FUNCTION security_platform_enrollment_lifecycle_record_immutable();

CREATE TRIGGER security_platform_enrollment_lifecycle_approval_no_mutation
    BEFORE UPDATE OR DELETE ON security_platform_enrollment_lifecycle_approval
    FOR EACH ROW EXECUTE FUNCTION security_platform_enrollment_lifecycle_record_immutable();

CREATE TRIGGER security_platform_enrollment_lifecycle_approval_no_truncate
    BEFORE TRUNCATE ON security_platform_enrollment_lifecycle_approval
    FOR EACH STATEMENT EXECUTE FUNCTION security_platform_enrollment_lifecycle_record_immutable();

-- Tenant runtime roles must not mutate these global lifecycle tables directly.
