package tech.kayys.numou.security.application.authorization;

import tech.kayys.numou.security.domain.authorization.Permission;
import tech.kayys.numou.security.domain.policy.PolicyResource;

import java.util.Objects;

/**
 * Caller intent only. Tenant and principal are deliberately absent and are taken
 * from Security's verified execution context.
 */
public record PolicyEvaluationCommand(Permission permission, PolicyResource resource) {
    public PolicyEvaluationCommand {
        Objects.requireNonNull(permission, "permission cannot be null");
        Objects.requireNonNull(resource, "resource cannot be null");
        if (!permission.resource().equals(resource.resourceType())) {
            throw new IllegalArgumentException("permission resource must match requested resource type");
        }
    }
}
