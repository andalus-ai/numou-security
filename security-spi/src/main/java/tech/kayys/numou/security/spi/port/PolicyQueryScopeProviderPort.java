package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.valueobject.ActionType;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.query.PolicyQueryScope;

/**
 * Security-owned compiler for effective policy rules into bounded collection predicates.
 *
 * <p>Implementations must use a tenant-consistent effective policy snapshot
 * and trusted subject resolution, apply explicit DENY over ALLOW, and default
 * deny. Type-wide and instance-specific rules must both be represented in
 * the returned scope. A successful return must be audited before emission.
 */
public interface PolicyQueryScopeProviderPort {

    Uni<PolicyQueryScope> compileScope(
            VerifiedPrincipalContext verifiedContext,
            String resourceType,
            ActionType action);
}
