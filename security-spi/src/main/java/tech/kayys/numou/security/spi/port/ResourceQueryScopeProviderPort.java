package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authorization.ActionType;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.query.ResourceQueryScope;

/**
 * Capability-owned compiler for bounded collection-query authorization scopes.
 *
 * <p>Implementations validate resource ownership/visibility and create a
 * server-side scope reference that the capability's repository adapter
 * translates into parameterized database predicates. The implementation
 * must constrain every query by the verified tenant and principal context.
 */
public interface ResourceQueryScopeProviderPort {

    Uni<ResourceQueryScope> createScope(
            VerifiedPrincipalContext verifiedContext,
            String resourceType,
            ActionType action,
            int requestedPageSize);
}
