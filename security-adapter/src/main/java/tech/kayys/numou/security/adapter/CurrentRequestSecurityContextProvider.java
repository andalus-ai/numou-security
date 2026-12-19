package tech.kayys.numou.security.adapter;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.application.authz.RolePermissionMatrix;
import tech.kayys.numou.security.application.context.SecurityContextProvider;
import tech.kayys.numou.security.domain.authentication.AuthenticationInfo;
import tech.kayys.numou.security.domain.authentication.AuthenticationMethod;
import tech.kayys.numou.security.domain.authorization.SecurityContext;

import java.time.Instant;
import java.util.Optional;

/**
 * Capability-wide bridge from the verified HTTP identity to the canonical
 * Security domain context. The source remains request-scoped so Quarkus can
 * associate it with the active Vert.x duplicated context across Mutiny stages.
 */
@ApplicationScoped
public class CurrentRequestSecurityContextProvider implements SecurityContextProvider {

    private final CurrentSecurity current;
    private final RolePermissionMatrix permissions;

    @Inject
    public CurrentRequestSecurityContextProvider(CurrentSecurity current, RolePermissionMatrix permissions) {
        this.current = current;
        this.permissions = permissions;
    }

    @Override
    public Optional<SecurityContext> current() {
        final tech.kayys.numou.security.application.context.SecurityContext request;
        try {
            request = current.require();
        } catch (IllegalStateException absentRequestContext) {
            return Optional.empty();
        }

        return Optional.of(new SecurityContext(
                request.principal(),
                TenantId.of(request.tenantId()),
                AuthenticationInfo.authenticated(AuthenticationMethod.OIDC, Instant.now()),
                permissions.permissionsFor(request.roles())));
    }

    @Override
    public SecurityContext require() {
        return current().orElseThrow(() -> new IllegalStateException(
                "No verified security context is available for this execution"));
    }
}
