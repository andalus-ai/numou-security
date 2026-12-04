-- Security-owned business audit persistence.
-- Idempotent for installations that already received the historical Core V100 migration.
CREATE TABLE IF NOT EXISTS platform_audit (
    audit_id        bigserial   PRIMARY KEY,
    tenant_id       uuid        NOT NULL,
    actor           text        NOT NULL,
    action          text        NOT NULL,
    resource        text        NOT NULL,
    resource_id     text        NOT NULL DEFAULT '',
    occurred_at     timestamptz NOT NULL,
    correlation_id  text        NOT NULL DEFAULT '',
    changes         text        NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS platform_audit_resource_idx
    ON platform_audit (tenant_id, resource, resource_id, audit_id);

CREATE OR REPLACE FUNCTION platform_audit_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'platform_audit is append-only'
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS platform_audit_no_update ON platform_audit;
CREATE TRIGGER platform_audit_no_update
    BEFORE UPDATE OR DELETE ON platform_audit
    FOR EACH ROW EXECUTE FUNCTION platform_audit_immutable();

DROP TRIGGER IF EXISTS platform_audit_no_truncate ON platform_audit;
CREATE TRIGGER platform_audit_no_truncate
    BEFORE TRUNCATE ON platform_audit
    FOR EACH STATEMENT EXECUTE FUNCTION platform_audit_immutable();

ALTER TABLE platform_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform_audit FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS platform_audit_read ON platform_audit;
CREATE POLICY platform_audit_read ON platform_audit FOR SELECT
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS platform_audit_insert ON platform_audit;
CREATE POLICY platform_audit_insert ON platform_audit FOR INSERT WITH CHECK (true);
