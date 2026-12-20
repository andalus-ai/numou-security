package tech.kayys.numou.security.spi.context;

import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.Principal;

import java.util.Objects;

/**
 * Immutable identity and tenant scope established by the Security authentication boundary.
 *
 * <p>This value contains no token, credential, request header, or client-supplied identity data.
 * A tenant is present only after Security has resolved and verified the request scope.
 */
public record VerifiedPrincipalContext(Principal principal, TenantId tenantId) {

    public VerifiedPrincipalContext {
        Objects.requireNonNull(principal, "principal cannot be null");
        Objects.requireNonNull(tenantId, "tenantId cannot be null");
    }
}
