package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.policy.PolicySubject;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;

import java.util.Set;

/**
 * Resolves trusted policy subjects for an already verified principal context.
 *
 * <p>Implementations may resolve Security-owned role/group assignments but must not
 * accept subject identifiers from the authorization request. This general application
 * contract is for HUMAN principals; service workloads use ServiceAuthorizationService.
 */
@FunctionalInterface
public interface PolicySubjectResolverPort {

    Uni<Set<PolicySubject>> resolve(VerifiedPrincipalContext context);
}
