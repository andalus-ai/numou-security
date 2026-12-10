-- Secret versions and revocation are append-only security history.
-- Corrections require a new version; revocation is irreversible.
CREATE OR REPLACE FUNCTION reject_vault_secret_history_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'vault secret history is immutable' USING ERRCODE = '55000';
END;
$$;

DROP TRIGGER IF EXISTS trg_vault_secret_version_immutable ON vault_secret_version;
CREATE TRIGGER trg_vault_secret_version_immutable
    BEFORE UPDATE OR DELETE ON vault_secret_version
    FOR EACH ROW EXECUTE FUNCTION reject_vault_secret_history_mutation();

DROP TRIGGER IF EXISTS trg_vault_secret_lifecycle_immutable ON vault_secret_lifecycle;
CREATE TRIGGER trg_vault_secret_lifecycle_immutable
    BEFORE UPDATE OR DELETE ON vault_secret_lifecycle
    FOR EACH ROW EXECUTE FUNCTION reject_vault_secret_history_mutation();
