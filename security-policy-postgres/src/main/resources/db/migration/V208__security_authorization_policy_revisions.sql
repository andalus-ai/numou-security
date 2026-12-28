-- General tenant policy revision store. Every read/write is tenant-bound and RLS protected.
CREATE TABLE IF NOT EXISTS security_authorization_policy_revisions (
    tenant_id UUID NOT NULL,
    policy_id UUID NOT NULL,
    revision BIGINT NOT NULL CHECK (revision > 0),
    name VARCHAR(200) NOT NULL CHECK (length(btrim(name)) > 0),
    status VARCHAR(16) NOT NULL CHECK (status IN ('DRAFT', 'PUBLISHED', 'REVOKED')),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, policy_id, revision),
    CHECK (updated_at >= created_at)
);

CREATE INDEX IF NOT EXISTS ix_auth_policy_revision_latest
    ON security_authorization_policy_revisions (tenant_id, policy_id, revision DESC)
    WHERE status <> 'DRAFT';
CREATE INDEX IF NOT EXISTS ix_auth_policy_revision_status
    ON security_authorization_policy_revisions (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS security_authorization_policy_rules (
    tenant_id UUID NOT NULL,
    policy_id UUID NOT NULL,
    revision BIGINT NOT NULL,
    rule_id UUID NOT NULL,
    effect VARCHAR(8) NOT NULL CHECK (effect IN ('ALLOW', 'DENY')),
    subject_type VARCHAR(16) NOT NULL CHECK (subject_type IN ('PRINCIPAL', 'ROLE', 'SERVICE')),
    subject_identifier VARCHAR(256) NOT NULL CHECK (length(btrim(subject_identifier)) > 0),
    permission_resource VARCHAR(128) NOT NULL CHECK (length(btrim(permission_resource)) > 0),
    permission_action VARCHAR(128) NOT NULL CHECK (length(btrim(permission_action)) > 0),
    resource_type VARCHAR(128) NOT NULL CHECK (length(btrim(resource_type)) > 0),
    resource_scope VARCHAR(24) NOT NULL CHECK (resource_scope IN ('RESOURCE_TYPE', 'RESOURCE_INSTANCE')),
    resource_id VARCHAR(512) NOT NULL DEFAULT '',
    valid_from TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, policy_id, revision, rule_id),
    FOREIGN KEY (tenant_id, policy_id, revision)
        REFERENCES security_authorization_policy_revisions (tenant_id, policy_id, revision)
        ON DELETE RESTRICT,
    CHECK (permission_resource = resource_type),
    CHECK ((resource_scope = 'RESOURCE_TYPE' AND resource_id = '')
        OR (resource_scope = 'RESOURCE_INSTANCE' AND length(btrim(resource_id)) > 0)),
    CHECK (valid_until IS NULL OR valid_until > valid_from)
);

CREATE INDEX IF NOT EXISTS ix_auth_policy_rules_subject
    ON security_authorization_policy_rules (tenant_id, subject_type, subject_identifier);
CREATE INDEX IF NOT EXISTS ix_auth_policy_rules_resource
    ON security_authorization_policy_rules (tenant_id, resource_type, permission_action, resource_scope);

CREATE TABLE IF NOT EXISTS security_authorization_policy_events (
    event_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    policy_id UUID NOT NULL,
    revision BIGINT NOT NULL,
    actor_principal_id UUID NOT NULL,
    event_type VARCHAR(40) NOT NULL CHECK (event_type IN (
        'POLICY_DRAFT_CREATED', 'POLICY_REVISION_DRAFT_CREATED',
        'POLICY_PUBLISHED', 'POLICY_REVOKED'
    )),
    occurred_at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL,
    FOREIGN KEY (tenant_id, policy_id, revision)
        REFERENCES security_authorization_policy_revisions (tenant_id, policy_id, revision)
        ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS ix_auth_policy_events_tenant_policy
    ON security_authorization_policy_events (tenant_id, policy_id, occurred_at, event_id);

CREATE TABLE IF NOT EXISTS security_authorization_policy_outbox (
    event_id UUID PRIMARY KEY REFERENCES security_authorization_policy_events(event_id) ON DELETE RESTRICT,
    tenant_id UUID NOT NULL,
    aggregate_id UUID NOT NULL,
    event_type VARCHAR(40) NOT NULL,
    payload JSONB NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    published_at TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    lease_owner VARCHAR(128),
    lease_until TIMESTAMPTZ,
    last_error VARCHAR(500)
);
CREATE INDEX IF NOT EXISTS ix_auth_policy_outbox_pending
    ON security_authorization_policy_outbox (occurred_at, event_id)
    WHERE published_at IS NULL;


CREATE OR REPLACE FUNCTION security_auth_policy_truncate_guard() RETURNS trigger AS $policy_guard$
BEGIN
    RAISE EXCEPTION 'authorization policy history cannot be truncated';
END;
$policy_guard$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION security_auth_policy_revision_insert_guard() RETURNS trigger AS $$
BEGIN
    IF NEW.status <> 'DRAFT' THEN
        RAISE EXCEPTION 'authorization policy revisions must be created as DRAFT';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_auth_policy_revision_insert_guard ON security_authorization_policy_revisions;
CREATE TRIGGER trg_auth_policy_revision_insert_guard
    BEFORE INSERT ON security_authorization_policy_revisions
    FOR EACH ROW EXECUTE FUNCTION security_auth_policy_revision_insert_guard();

CREATE OR REPLACE FUNCTION security_auth_policy_revision_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'authorization policy revisions are immutable and cannot be deleted';
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.policy_id IS DISTINCT FROM OLD.policy_id
       OR NEW.revision IS DISTINCT FROM OLD.revision
       OR NEW.name IS DISTINCT FROM OLD.name
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'authorization policy revision identity and content are immutable';
    END IF;
    IF NOT (
        (OLD.status = 'DRAFT' AND NEW.status = 'PUBLISHED')
        OR (OLD.status = 'PUBLISHED' AND NEW.status = 'REVOKED')
    ) OR NEW.updated_at <= OLD.updated_at THEN
        RAISE EXCEPTION 'invalid authorization policy lifecycle transition';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_auth_policy_revision_guard ON security_authorization_policy_revisions;
CREATE TRIGGER trg_auth_policy_revision_guard
    BEFORE UPDATE OR DELETE ON security_authorization_policy_revisions
    FOR EACH ROW EXECUTE FUNCTION security_auth_policy_revision_guard();
DROP TRIGGER IF EXISTS trg_auth_policy_revision_no_truncate ON security_authorization_policy_revisions;
CREATE TRIGGER trg_auth_policy_revision_no_truncate
    BEFORE TRUNCATE ON security_authorization_policy_revisions
    FOR EACH STATEMENT EXECUTE FUNCTION security_auth_policy_truncate_guard();

CREATE OR REPLACE FUNCTION security_auth_policy_rule_insert_guard() RETURNS trigger AS $$
DECLARE parent_status VARCHAR(16);
BEGIN
    SELECT status INTO parent_status
    FROM security_authorization_policy_revisions
    WHERE tenant_id = NEW.tenant_id AND policy_id = NEW.policy_id AND revision = NEW.revision;
    IF parent_status IS DISTINCT FROM 'DRAFT' THEN
        RAISE EXCEPTION 'rules can only be inserted for a DRAFT authorization policy revision';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_auth_policy_rule_insert_guard ON security_authorization_policy_rules;
CREATE TRIGGER trg_auth_policy_rule_insert_guard
    BEFORE INSERT ON security_authorization_policy_rules
    FOR EACH ROW EXECUTE FUNCTION security_auth_policy_rule_insert_guard();

CREATE OR REPLACE FUNCTION security_auth_policy_rule_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'authorization policy rules are immutable';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_auth_policy_rule_immutable ON security_authorization_policy_rules;
CREATE TRIGGER trg_auth_policy_rule_immutable
    BEFORE UPDATE OR DELETE ON security_authorization_policy_rules
    FOR EACH ROW EXECUTE FUNCTION security_auth_policy_rule_immutable();
DROP TRIGGER IF EXISTS trg_auth_policy_rule_no_truncate ON security_authorization_policy_rules;
CREATE TRIGGER trg_auth_policy_rule_no_truncate
    BEFORE TRUNCATE ON security_authorization_policy_rules
    FOR EACH STATEMENT EXECUTE FUNCTION security_auth_policy_truncate_guard();

CREATE OR REPLACE FUNCTION security_auth_policy_event_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'authorization policy lifecycle events are append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_auth_policy_event_immutable ON security_authorization_policy_events;
CREATE TRIGGER trg_auth_policy_event_immutable
    BEFORE UPDATE OR DELETE ON security_authorization_policy_events
    FOR EACH ROW EXECUTE FUNCTION security_auth_policy_event_immutable();
DROP TRIGGER IF EXISTS trg_auth_policy_event_no_truncate ON security_authorization_policy_events;
CREATE TRIGGER trg_auth_policy_event_no_truncate
    BEFORE TRUNCATE ON security_authorization_policy_events
    FOR EACH STATEMENT EXECUTE FUNCTION security_auth_policy_truncate_guard();

DROP TRIGGER IF EXISTS trg_auth_policy_outbox_no_truncate ON security_authorization_policy_outbox;
CREATE TRIGGER trg_auth_policy_outbox_no_truncate
    BEFORE TRUNCATE ON security_authorization_policy_outbox
    FOR EACH STATEMENT EXECUTE FUNCTION security_auth_policy_truncate_guard();

-- Every table is protected by the trusted transaction-local tenant setting.
DO $$
DECLARE table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'security_authorization_policy_revisions',
        'security_authorization_policy_rules',
        'security_authorization_policy_events',
        'security_authorization_policy_outbox'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', table_name);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = nullif(current_setting(''app.tenant_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''app.tenant_id'', true), '''')::uuid)',
            table_name);
    END LOOP;
END;
$$;
