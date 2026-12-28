package tech.kayys.numou.security.spi.query;

import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.valueobject.ActionType;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Compiled policy constraints for a collection query.
 *
 * <p>The repository must apply the equivalent of:
 * tenant_id = verifiedTenant AND
 * (typeWideAllow OR resource_id IN allowedResourceIds) AND
 * resource_id NOT IN deniedResourceIds.
 *
 * <p>Explicit DENY always wins. A type-wide DENY is represented by
 * typeWideAllow=false and an empty allowedResourceIds set.
 */
public record PolicyQueryScope(
        UUID scopeId,
        TenantId tenantId,
        PrincipalId principalId,
        String resourceType,
        ActionType action,
        boolean typeWideAllow,
        Set<String> allowedResourceIds,
        Set<String> deniedResourceIds,
        Instant expiresAt) {

    public static final int MAX_EXPLICIT_RESOURCE_IDS = 10_000;

    public PolicyQueryScope {
        Objects.requireNonNull(scopeId, "scopeId cannot be null");
        Objects.requireNonNull(tenantId, "tenantId cannot be null");
        Objects.requireNonNull(principalId, "principalId cannot be null");
        Objects.requireNonNull(resourceType, "resourceType cannot be null");
        Objects.requireNonNull(action, "action cannot be null");
        Objects.requireNonNull(allowedResourceIds, "allowedResourceIds cannot be null");
        Objects.requireNonNull(deniedResourceIds, "deniedResourceIds cannot be null");
        Objects.requireNonNull(expiresAt, "expiresAt cannot be null");
        resourceType = resourceType.trim().toLowerCase(java.util.Locale.ROOT);
        if (resourceType.isEmpty()) {
            throw new IllegalArgumentException("resourceType cannot be blank");
        }
        allowedResourceIds = Set.copyOf(allowedResourceIds);
        deniedResourceIds = Set.copyOf(deniedResourceIds);
        if (allowedResourceIds.stream().anyMatch(id -> id == null || id.isBlank())
                || deniedResourceIds.stream().anyMatch(id -> id == null || id.isBlank())) {
            throw new IllegalArgumentException("Policy resource IDs cannot be null or blank");
        }
        if (allowedResourceIds.size() + deniedResourceIds.size() > MAX_EXPLICIT_RESOURCE_IDS) {
            throw new IllegalArgumentException("Policy query scope exceeds explicit resource ID limit");
        }
        if (!typeWideAllow && allowedResourceIds.isEmpty()) {
            throw new IllegalArgumentException("Policy query scope contains no allowed resources");
        }
    }
}
