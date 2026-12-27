package tech.kayys.numou.security.domain.policy;

import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.Permission;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;

/**
 * Trusted, fully resolved inputs for deterministic policy evaluation.
 * Subject references must be produced by the application boundary, not copied from request payloads.
 */
public record PolicyEvaluationContext(
        TenantId tenantId,
        Set<PolicySubject> subjects,
        Permission permission,
        PolicyResource resource,
        Instant evaluatedAt) {

    public PolicyEvaluationContext {
        Objects.requireNonNull(tenantId, "tenantId cannot be null");
        subjects = Set.copyOf(Objects.requireNonNull(subjects, "subjects cannot be null"));
        if (subjects.isEmpty()) {
            throw new IllegalArgumentException("at least one trusted subject reference is required");
        }
        Objects.requireNonNull(permission, "permission cannot be null");
        permission = Permission.of(permission.resource(), permission.action());
        Objects.requireNonNull(resource, "resource cannot be null");
        if (!permission.resource().equals(resource.resourceType())) {
            throw new IllegalArgumentException("permission resource must match requested resource type");
        }
        Objects.requireNonNull(evaluatedAt, "evaluatedAt cannot be null");
    }
}
