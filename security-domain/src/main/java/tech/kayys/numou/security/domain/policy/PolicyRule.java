package tech.kayys.numou.security.domain.policy;

import tech.kayys.numou.security.domain.authorization.Permission;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/** Immutable rule. Attribute conditions are deliberately deferred to a typed follow-up contract. */
public record PolicyRule(
        UUID id,
        PolicyEffect effect,
        PolicySubject subject,
        Permission permission,
        PolicyResource resource,
        Instant validFrom,
        Instant validUntil) {

    public PolicyRule {
        Objects.requireNonNull(id, "id cannot be null");
        Objects.requireNonNull(effect, "effect cannot be null");
        Objects.requireNonNull(subject, "subject cannot be null");
        Objects.requireNonNull(permission, "permission cannot be null");
        permission = Permission.of(permission.resource(), permission.action());
        Objects.requireNonNull(resource, "resource cannot be null");
        if (!permission.resource().equals(resource.resourceType())) {
            throw new IllegalArgumentException("permission resource must match policy resource type");
        }
        Objects.requireNonNull(validFrom, "validFrom cannot be null");
        if (validUntil != null && !validUntil.isAfter(validFrom)) {
            throw new IllegalArgumentException("validUntil must be after validFrom");
        }
    }

    public boolean effectiveAt(Instant instant) {
        Objects.requireNonNull(instant, "instant cannot be null");
        return !instant.isBefore(validFrom)
                && (validUntil == null || instant.isBefore(validUntil));
    }
}
