package tech.kayys.numou.security.spi.query;

import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.valueobject.ActionType;

import java.time.Instant;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;

/**
 * Server-issued, immutable authorization scope for a collection query.
 *
 * <p>The scope identifier is opaque to Security. The owning capability must
 * resolve it to a parameterized, database-enforced predicate and must not
 * accept client-created scope identifiers. This value is not SQL and must
 * never be interpolated into a query string.
 */
public record ResourceQueryScope(
        UUID scopeId,
        TenantId tenantId,
        PrincipalId principalId,
        String resourceType,
        String ownerCapability,
        ActionType action,
        ResourceQueryScopeKind kind,
        int maxPageSize,
        Instant expiresAt) {

    public ResourceQueryScope {
        Objects.requireNonNull(scopeId, "scopeId cannot be null");
        Objects.requireNonNull(tenantId, "tenantId cannot be null");
        Objects.requireNonNull(principalId, "principalId cannot be null");
        Objects.requireNonNull(resourceType, "resourceType cannot be null");
        Objects.requireNonNull(ownerCapability, "ownerCapability cannot be null");
        Objects.requireNonNull(action, "action cannot be null");
        Objects.requireNonNull(kind, "kind cannot be null");
        Objects.requireNonNull(expiresAt, "expiresAt cannot be null");
        resourceType = resourceType.trim().toLowerCase(Locale.ROOT);
        ownerCapability = ownerCapability.trim().toLowerCase(Locale.ROOT);
        if (resourceType.isEmpty()) {
            throw new IllegalArgumentException("resourceType cannot be blank");
        }
        if (ownerCapability.isEmpty()) {
            throw new IllegalArgumentException("ownerCapability cannot be blank");
        }
        if (maxPageSize < 1) {
            throw new IllegalArgumentException("maxPageSize must be positive");
        }
    }
}
