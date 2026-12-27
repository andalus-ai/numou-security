package tech.kayys.numou.security.domain.policy;

import java.util.List;
import java.util.Objects;
import java.util.UUID;

/** Immutable policy decision and deterministic evidence identifiers. */
public record PolicyEvaluationResult(
        Outcome outcome,
        Reason reason,
        List<UUID> matchedRuleIds) {

    public enum Outcome {
        ALLOW,
        DENY
    }

    public enum Reason {
        ALLOW,
        EXPLICIT_DENY,
        NO_MATCH,
        TENANT_MISMATCH,
        AMBIGUOUS_POLICY_SET,
        INVALID_POLICY_SET
    }

    public PolicyEvaluationResult {
        Objects.requireNonNull(outcome, "outcome cannot be null");
        Objects.requireNonNull(reason, "reason cannot be null");
        matchedRuleIds = List.copyOf(Objects.requireNonNull(matchedRuleIds, "matchedRuleIds cannot be null"));
        if (outcome == Outcome.ALLOW && reason != Reason.ALLOW) {
            throw new IllegalArgumentException("ALLOW outcome requires ALLOW reason");
        }
        if (outcome == Outcome.DENY && reason == Reason.ALLOW) {
            throw new IllegalArgumentException("DENY outcome cannot have ALLOW reason");
        }
    }

    public boolean allowed() {
        return outcome == Outcome.ALLOW;
    }

    public static PolicyEvaluationResult deny(Reason reason, List<UUID> matchedRuleIds) {
        if (reason == Reason.ALLOW) {
            throw new IllegalArgumentException("DENY result cannot use ALLOW reason");
        }
        return new PolicyEvaluationResult(Outcome.DENY, reason, matchedRuleIds);
    }

    public static PolicyEvaluationResult allow(List<UUID> matchedRuleIds) {
        return new PolicyEvaluationResult(Outcome.ALLOW, Reason.ALLOW, matchedRuleIds);
    }
}
