package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.PrincipalSubjectBinding;
import java.util.Optional;
import java.util.UUID;

/** Tenant-scoped persistence boundary for Security-owned subject bindings. */
public interface PrincipalSubjectBindingRepositoryPort {
    /** Atomic insert-if-absent on tenant/principal/type/subject tuple; replay returns existing active binding. */
    Uni<PrincipalSubjectBinding> createIfAbsent(PrincipalSubjectBinding binding);
    /** Must include tenant_id in the database predicate. */
    Uni<Optional<PrincipalSubjectBinding>> findById(TenantId tenantId, UUID bindingId);
    /** Tenant-scoped optimistic update; expectedVersion must match the persisted version. */
    Uni<Boolean> replaceIfVersion(TenantId tenantId, PrincipalSubjectBinding binding, long expectedVersion);
}
