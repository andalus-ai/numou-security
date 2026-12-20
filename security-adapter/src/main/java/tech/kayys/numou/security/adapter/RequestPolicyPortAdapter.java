package tech.kayys.numou.security.adapter;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tech.kayys.numou.security.application.authz.RolePermissionMatrix;
import tech.kayys.numou.security.domain.authorization.Permission;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.spi.port.PolicyPort;
import tech.kayys.numou.foundation.domain.tenant.TenantId;

import java.util.Objects;
import java.util.Set;

/**
 * Resolves the SPI policy contract from the already-verified request identity.
 *
 * <p>This adapter deliberately does not parse JWT claims or accept role/tenant
 * data from an authorization request. The request filter is the trust boundary;
 * this adapter only reuses the role set attached to its verified context.
 *
 * <p>This implementation is request-bound. Background jobs and non-HTTP
 * executions must provide their own trusted PolicyPort implementation rather
 * than fabricating a request context or inheriting a previous request.
 */
@ApplicationScoped
public class RequestPolicyPortAdapter implements PolicyPort {

    private final CurrentSecurity currentSecurity;
    private final RolePermissionMatrix rolePermissionMatrix;

    @Inject
    public RequestPolicyPortAdapter(
            CurrentSecurity currentSecurity,
            RolePermissionMatrix rolePermissionMatrix) {
        this.currentSecurity = Objects.requireNonNull(currentSecurity, "currentSecurity cannot be null");
        this.rolePermissionMatrix = Objects.requireNonNull(rolePermissionMatrix, "rolePermissionMatrix cannot be null");
    }

    @Override
    public Uni<Set<Permission>> permissionsFor(Principal principal, TenantId tenantId) {
        Objects.requireNonNull(principal, "principal cannot be null");
        Objects.requireNonNull(tenantId, "tenantId cannot be null");

        return Uni.createFrom().item(() -> {
            final var verified = currentSecurity.require();

            if (!verified.principal().id().equals(principal.id())) {
                throw new SecurityException("Authorization principal does not match verified execution identity");
            }
            if (!verified.tenantId().equals(tenantId.value())) {
                throw new SecurityException("Authorization tenant does not match verified execution tenant");
            }

            return rolePermissionMatrix.permissionsFor(verified.roles());
        });
    }
}
