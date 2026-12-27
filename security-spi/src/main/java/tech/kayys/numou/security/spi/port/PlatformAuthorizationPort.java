package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authorization.AccessDecision;
import tech.kayys.numou.security.spi.context.PlatformAccessRequest;
import tech.kayys.numou.security.spi.context.VerifiedPlatformPrincipalContext;

/** Authorization boundary for globally scoped platform resources. */
public interface PlatformAuthorizationPort {
    /**
     * Implementations must evaluate exact grants for the verified PLATFORM actor and resource tuple.
     * Missing grants, unknown resources, mismatched provenance and policy outages must deny.
     * PLATFORM identity is not itself a grant; do not adapt tenant membership or human RBAC here.
     */
    Uni<AccessDecision> authorize(
            VerifiedPlatformPrincipalContext principalContext, PlatformAccessRequest request);
}
