package tech.kayys.numou.security.spi.query;

import java.time.Instant;
import java.util.Objects;

/**
 * Final collection authorization result. Repository adapters must enforce
 * both policy constraints and the resource owner's scope in the same query.
 */
public record AuthorizedResourceQuery(
        PolicyQueryScope policyScope,
        ResourceQueryScope resourceScope) {

    public AuthorizedResourceQuery {
        Objects.requireNonNull(policyScope, "policyScope cannot be null");
        Objects.requireNonNull(resourceScope, "resourceScope cannot be null");
        if (!policyScope.tenantId().equals(resourceScope.tenantId())
                || !policyScope.principalId().equals(resourceScope.principalId())
                || !policyScope.resourceType().equals(resourceScope.resourceType())
                || policyScope.action() != resourceScope.action()) {
            throw new IllegalArgumentException("Policy and resource query scopes must describe the same request");
        }
    }

    /** Earliest expiry of the two independently compiled authorization scopes. */
    public Instant expiresAt() {
        return policyScope.expiresAt().isBefore(resourceScope.expiresAt())
                ? policyScope.expiresAt()
                : resourceScope.expiresAt();
    }
}
