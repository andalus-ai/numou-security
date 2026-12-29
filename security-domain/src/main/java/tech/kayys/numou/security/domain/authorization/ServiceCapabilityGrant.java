package tech.kayys.numou.security.domain.authorization;

import tech.kayys.numou.security.domain.valueobject.ActionType;

import java.util.Objects;

/**
 * Server-owned mapping from one delegated workload scope to one exact
 * action/resource-type pair. This grant does not authorize a resource
 * instance; the resource owner must still enforce ownership and query scope.
 */
public record ServiceCapabilityGrant(String requiredScope, ActionType action, String resourceType) {
    public ServiceCapabilityGrant {
        requiredScope = requireText(requiredScope, "requiredScope", 128);
        if (!requiredScope.matches("[a-z][a-z0-9:._/-]*")) {
            throw new IllegalArgumentException("requiredScope must be a stable lower-case delegated scope");
        }
        Objects.requireNonNull(action, "action is required");
        resourceType = requireText(resourceType, "resourceType", 128);
        if (!resourceType.matches("[a-z][a-z0-9.-]*")) {
            throw new IllegalArgumentException("resourceType must be a stable lower-case identifier");
        }
    }

    public boolean matches(String delegatedScope, ActionType requestedAction, String requestedResourceType) {
        return requiredScope.equals(delegatedScope)
                && action == requestedAction
                && resourceType.equals(requestedResourceType);
    }

    private static String requireText(String value, String field, int maxLength) {
        if (value == null || value.isBlank() || value.length() > maxLength
                || value.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException(field + " must contain 1.." + maxLength + " printable characters");
        }
        return value.trim();
    }
}
