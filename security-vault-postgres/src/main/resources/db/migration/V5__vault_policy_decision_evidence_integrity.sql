-- Bind each recorded policy decision to the exact tenant-local policy evidence.
-- Revision zero is reserved for the default-deny/no-policy state.
CREATE OR REPLACE FUNCTION validate_vault_policy_decision_evidence() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.policy_revision = 0 THEN
        IF NEW.matched_rule_id IS NOT NULL THEN
            RAISE EXCEPTION 'default policy decision cannot reference a matched rule'
                USING ERRCODE = '23503';
        END IF;
        RETURN NEW;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM vault_policy_revision
        WHERE tenant_id = NEW.tenant_id AND revision = NEW.policy_revision
    ) THEN
        RAISE EXCEPTION 'policy decision references an unknown tenant revision'
            USING ERRCODE = '23503';
    END IF;

    IF NEW.matched_rule_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM vault_policy_rule
        WHERE tenant_id = NEW.tenant_id
          AND revision = NEW.policy_revision
          AND rule_id = NEW.matched_rule_id
    ) THEN
        RAISE EXCEPTION 'policy decision matched rule is outside its tenant revision'
            USING ERRCODE = '23503';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_vault_policy_decision_evidence ON vault_policy_decision_audit;
CREATE TRIGGER trg_vault_policy_decision_evidence
    BEFORE INSERT ON vault_policy_decision_audit
    FOR EACH ROW EXECUTE FUNCTION validate_vault_policy_decision_evidence();
