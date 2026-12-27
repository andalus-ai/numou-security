package tech.kayys.numou.security.domain.policy;

import java.util.Locale;
import java.util.Objects;

/** Resource target. A type-wide target is explicit and must be constrained by resource registration. */
public record PolicyResource(String resourceType, PolicyResourceScope scope, String resourceId) {
    public PolicyResource {
        resourceType = required(resourceType, "resourceType").toLowerCase(Locale.ROOT);
        Objects.requireNonNull(scope, "scope cannot be null");
        resourceId = resourceId == null ? "" : resourceId.trim();
        if (scope == PolicyResourceScope.RESOURCE_INSTANCE && resourceId.isEmpty()) {
            throw new IllegalArgumentException("resourceId is required for RESOURCE_INSTANCE scope");
        }
        if (scope == PolicyResourceScope.RESOURCE_TYPE && !resourceId.isEmpty()) {
            throw new IllegalArgumentException("resourceId must be empty for RESOURCE_TYPE scope");
        }
    }

    public static PolicyResource resourceType(String resourceType) {
        return new PolicyResource(resourceType, PolicyResourceScope.RESOURCE_TYPE, "");
    }

    public static PolicyResource resourceInstance(String resourceType, String resourceId) {
        return new PolicyResource(resourceType, PolicyResourceScope.RESOURCE_INSTANCE, resourceId);
    }

    private static String required(String value, String name) {
        Objects.requireNonNull(value, name + " cannot be null");
        String normalized = value.trim();
        if (normalized.isEmpty()) {
            throw new IllegalArgumentException(name + " cannot be blank");
        }
        return normalized;
    }
}
