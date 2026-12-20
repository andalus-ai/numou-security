package tech.kayys.numou.security.domain.authorization;

import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Authenticated actor identity. Tenant membership and actor kind are separate
 * facts; an empty membership set never grants platform authority.
 *
 * @param id principal identity
 * @param handle login or service name for audit
 * @param tenantIds authoritative human tenant memberships (never service bindings)
 * @param kind explicit actor kind
 */
public record Principal(
        PrincipalId id,
        String handle,
        Set<TenantId> tenantIds,
        PrincipalKind kind) {

    public Principal {
        Objects.requireNonNull(id, "id cannot be null");
        Objects.requireNonNull(handle, "handle cannot be null");
        tenantIds = tenantIds == null ? Set.of() : Set.copyOf(tenantIds);
        Objects.requireNonNull(kind, "kind cannot be null");
        if (kind != PrincipalKind.HUMAN && !tenantIds.isEmpty()) {
            throw new IllegalArgumentException("Only HUMAN principals may carry tenant memberships");
        }
    }

    /**
     * Source-compatible constructor. Legacy callers are treated as HUMAN,
     * including when the membership set is empty. Platform authority must be
     * explicitly established with {@link #platform(PrincipalId, String)}.
     */
    public Principal(PrincipalId id, String handle, Set<TenantId> tenantIds) {
        this(id, handle, tenantIds, PrincipalKind.HUMAN);
    }

    public static Principal human(PrincipalId id, String handle, Set<TenantId> memberships) {
        return new Principal(id, handle, memberships, PrincipalKind.HUMAN);
    }

    /** Creates a service actor descriptor; it must only be used after workload identity verification. */
    public static Principal service(PrincipalId id, String serviceName) {
        return new Principal(id, serviceName, Set.of(), PrincipalKind.SERVICE);
    }

    /**
     * Creates a platform actor descriptor. This factory is not authentication:
     * callers must obtain platform provenance from a trusted server-side boundary.
     */
    public static Principal platform(PrincipalId id, String handle) {
        return new Principal(id, handle, Set.of(), PrincipalKind.PLATFORM);
    }

    /** True when this HUMAN principal is a member of the given tenant. */
    public boolean isMemberOf(TenantId tenantId) {
        return kind == PrincipalKind.HUMAN && tenantId != null && tenantIds.contains(tenantId);
    }

    /** Backwards-compatible overload for UUID tenantId. */
    public boolean isMemberOf(UUID tenantId) {
        return tenantId != null && isMemberOf(TenantId.of(tenantId));
    }

    /** True only for an explicitly constructed platform actor, never inferred from empty memberships. */
    public boolean isPlatformPrincipal() {
        return kind == PrincipalKind.PLATFORM;
    }

    /** Convenience builder for a single-tenant HUMAN principal with TenantId. */
    public static Principal of(PrincipalId id, String handle, TenantId tenantId) {
        final var tenants = new LinkedHashSet<TenantId>();
        if (tenantId != null) {
            tenants.add(tenantId);
        }
        return human(id, handle, Collections.unmodifiableSet(tenants));
    }

    /** Convenience builder for a single-tenant HUMAN principal with UUID. */
    public static Principal of(PrincipalId id, String handle, UUID tenantId) {
        return of(id, handle, tenantId != null ? TenantId.of(tenantId) : null);
    }
}
