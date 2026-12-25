package tech.kayys.numou.security.domain.authorization;

import tech.kayys.numou.security.domain.authentication.ServiceExecutionIdentity;
import tech.kayys.numou.security.domain.valueobject.ActionType;

import java.util.Objects;

/**
 * Authorization intent for a verified non-human workload.
 *
 * <p>The tenant is taken from the verified service identity; callers cannot
 * select a different tenant on this request. This is distinct from the
 * human-membership-based {@link AccessRequest}.
 */
public record ServiceAccessRequest(
        ServiceExecutionIdentity identity,
        ActionType action,
        String resourceType,
        String resourceId) {

    public ServiceAccessRequest {
        Objects.requireNonNull(identity, "identity is required");
        Objects.requireNonNull(action, "action is required");
        resourceType = requireText(resourceType, "resourceType", 128);
        resourceId = resourceId == null ? "" : resourceId.trim();
        if (resourceId.length() > 256 || resourceId.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("resourceId is invalid");
        }
    }

    private static String requireText(String value, String field, int maxLength) {
        if (value == null || value.isBlank() || value.length() > maxLength
                || value.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException(field + " is invalid");
        }
        return value.trim();
    }
}
