package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.ServicePrincipalRegistration;
import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.util.Optional;
import java.util.UUID;

/**
 * Tenant-scoped persistence contract for Security-owned workload registrations.
 *
 * <p>Implementations must enforce a unique registration for each
 * tenant/principal pair, use tenant predicates on every read/update, and use
 * optimistic version checks for replacement. Insert-if-absent returns false
 * on a uniqueness conflict; callers must load and compare the existing record
 * rather than treating a conflict as successful registration.
 */
public interface ServicePrincipalRegistrationRepositoryPort {

    /** Atomic insert-if-absent on (tenant_id, principal_id). */
    Uni<Boolean> createIfAbsent(ServicePrincipalRegistration registration);

    /** Tenant-scoped lookup by principal; must not disclose cross-tenant existence. */
    Uni<Optional<ServicePrincipalRegistration>> findByPrincipal(
            TenantId tenantId, PrincipalId principalId);

    /** Tenant-scoped lookup by registration ID; must include tenant_id in the predicate. */
    Uni<Optional<ServicePrincipalRegistration>> findById(TenantId tenantId, UUID registrationId);

    /** Tenant-scoped optimistic replacement; expectedVersion must match persisted version. */
    Uni<Boolean> replaceIfVersion(
            TenantId tenantId, ServicePrincipalRegistration registration, long expectedVersion);
}
