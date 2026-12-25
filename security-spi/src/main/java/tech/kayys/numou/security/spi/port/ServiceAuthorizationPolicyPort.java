package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authorization.AccessDecision;
import tech.kayys.numou.security.domain.authorization.ServiceAccessRequest;

/**
 * Trusted policy boundary for non-human workload authorization.
 *
 * <p>Implementations must map service identity scopes to the requested
 * action/resource using server-owned policy, enforce resource ownership and
 * tenant isolation, and fail closed for unknown services, audiences,
 * actions, resources or unavailable policy data. A scope string by itself
 * must never grant wildcard resource access. Do not translate scopes into
 * human roles or call the human Principal/PolicyPort path.
 */
public interface ServiceAuthorizationPolicyPort {

    Uni<AccessDecision> authorize(ServiceAccessRequest request);
}
