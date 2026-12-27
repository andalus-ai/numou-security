package tech.kayys.numou.security.application.authorization;

import tech.kayys.numou.security.domain.valueobject.ActionType;

import java.util.Locale;
import java.util.Objects;

/**
 * Caller input for collection authorization. Tenant and principal are
 * intentionally absent and are derived from verified Security context.
 */
public record ResourceQueryAuthorizationCommand(
        String resourceType,
        ActionType action,
        int requestedPageSize) {

    public ResourceQueryAuthorizationCommand {
        Objects.requireNonNull(resourceType, "resourceType cannot be null");
        Objects.requireNonNull(action, "action cannot be null");
        resourceType = resourceType.trim().toLowerCase(Locale.ROOT);
        if (resourceType.isEmpty()) {
            throw new IllegalArgumentException("resourceType cannot be blank");
        }
        if (requestedPageSize < 1) {
            throw new IllegalArgumentException("requestedPageSize must be positive");
        }
    }
}
