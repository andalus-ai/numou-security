package tech.kayys.numou.security.domain.authorization;

import tech.kayys.numou.security.domain.identifier.PrincipalId;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/** Explicit, exact-resource grant for a verified PLATFORM principal. */
public record PlatformGrant(UUID id, PrincipalId principalId, String permission, String resourceType,
        String resourceId, Instant validFrom, Instant validUntil, Instant revokedAt, long version) {
    public PlatformGrant {
        Objects.requireNonNull(id, "id cannot be null");
        Objects.requireNonNull(principalId, "principalId cannot be null");
        permission = required(permission, "permission");
        resourceType = required(resourceType, "resourceType");
        resourceId = required(resourceId, "resourceId");
        Objects.requireNonNull(validFrom, "validFrom cannot be null");
        if (validUntil != null && !validUntil.isAfter(validFrom)) throw new IllegalArgumentException("validUntil must be after validFrom");
        if (version < 0) throw new IllegalArgumentException("version cannot be negative");
    }
    public boolean effectiveAt(Instant at) {
        Objects.requireNonNull(at, "at cannot be null");
        return revokedAt == null && !at.isBefore(validFrom) && (validUntil == null || at.isBefore(validUntil));
    }
    private static String required(String value, String name) {
        Objects.requireNonNull(value, name + " cannot be null");
        if (value.isBlank()) throw new IllegalArgumentException(name + " cannot be blank");
        return value;
    }
}
