package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authorization.ServiceRegistration;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import java.util.Optional;
import java.util.UUID;

/**
 * Persistence boundary for Security-owned workload registrations.
 * Implementations enforce tenant-scoped uniqueness, durable optimistic concurrency,
 * and terminal revocation under concurrent updates.
 */
public interface ServiceRegistrationRepositoryPort {
    Uni<Optional<ServiceRegistration>> findByPrincipalAndTenant(PrincipalId principalId, UUID tenantId);
    /** Inserts only when no registration exists for this principal/tenant pair. */
    Uni<ServiceRegistration> createIfAbsent(ServiceRegistration registration);
    /** Compare-and-set replacement; false means the stored revision did not match expectedRevision. */
    Uni<Boolean> replaceIfRevision(ServiceRegistration registration, long expectedRevision);
}
