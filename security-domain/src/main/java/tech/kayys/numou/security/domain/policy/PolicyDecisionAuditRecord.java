package tech.kayys.numou.security.domain.policy;

import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.Permission;
import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/** Structured, credential-free evidence of one general policy evaluation. */
public record PolicyDecisionAuditRecord(
        UUID decisionId,
        TenantId tenantId,
        PrincipalId principalId,
        Permission permission,
        PolicyResource resource,
        PolicyEvaluationResult.Outcome outcome,
        PolicyEvaluationResult.Reason reason,
        List<UUID> matchedRuleIds,
        Instant evaluatedAt) {

    public PolicyDecisionAuditRecord {
        Objects.requireNonNull(decisionId, "decisionId cannot be null");
        Objects.requireNonNull(tenantId, "tenantId cannot be null");
        Objects.requireNonNull(principalId, "principalId cannot be null");
        Objects.requireNonNull(permission, "permission cannot be null");
        Objects.requireNonNull(resource, "resource cannot be null");
        Objects.requireNonNull(outcome, "outcome cannot be null");
        Objects.requireNonNull(reason, "reason cannot be null");
        matchedRuleIds = List.copyOf(Objects.requireNonNull(matchedRuleIds, "matchedRuleIds cannot be null"));
        Objects.requireNonNull(evaluatedAt, "evaluatedAt cannot be null");
        if (!permission.resource().equals(resource.resourceType())) {
            throw new IllegalArgumentException("permission resource must match audited resource type");
        }
        if (outcome == PolicyEvaluationResult.Outcome.ALLOW
                && reason != PolicyEvaluationResult.Reason.ALLOW) {
            throw new IllegalArgumentException("ALLOW outcome requires ALLOW reason");
        }
        if (outcome == PolicyEvaluationResult.Outcome.DENY
                && reason == PolicyEvaluationResult.Reason.ALLOW) {
            throw new IllegalArgumentException("DENY outcome cannot have ALLOW reason");
        }
    }

    public static PolicyDecisionAuditRecord from(
            TenantId tenantId,
            PrincipalId principalId,
            Permission permission,
            PolicyResource resource,
            PolicyEvaluationResult result,
            Instant evaluatedAt) {
        Objects.requireNonNull(result, "result cannot be null");
        return new PolicyDecisionAuditRecord(
                UUID.randomUUID(), tenantId, principalId, permission, resource,
                result.outcome(), result.reason(), result.matchedRuleIds(), evaluatedAt);
    }
}
