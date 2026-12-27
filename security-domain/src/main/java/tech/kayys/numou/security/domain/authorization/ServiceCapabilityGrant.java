package tech.kayys.numou.security.domain.authorization;

import tech.kayys.numou.security.domain.valueobject.ActionType;
import java.util.Objects;

/** Exact server-owned capability; a scope claim alone is never authorization. */
public record ServiceCapabilityGrant(String scope, ActionType action, String resourceType) {
    public ServiceCapabilityGrant {
        scope = requireText(scope, "scope", 128);
        action = Objects.requireNonNull(action, "action is required");
        resourceType = requireText(resourceType, "resourceType", 128);
        if ("*".equals(scope) || "*".equals(resourceType)) {
            throw new IllegalArgumentException("Wildcard service capabilities are not supported");
        }
    }
    public boolean matches(String presentedScope, ActionType requestedAction, String requestedResourceType) {
        return scope.equals(presentedScope) && action == requestedAction && resourceType.equals(requestedResourceType);
    }
    private static String requireText(String value, String field, int maxLength) {
        if (value == null || value.isBlank() || value.length() > maxLength
                || value.chars().anyMatch(Character::isISOControl)) throw new IllegalArgumentException(field + " is invalid");
        return value.trim();
    }
}
