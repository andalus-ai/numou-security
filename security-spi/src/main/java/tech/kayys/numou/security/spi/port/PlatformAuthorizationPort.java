package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authorization.AccessDecision;
import tech.kayys.numou.security.spi.context.PlatformAccessRequest;

/** Authorization boundary for globally scoped platform resources. */
public interface PlatformAuthorizationPort {
    /**
     * Implementations must obtain the current platform context from the trusted server-side
     * CurrentPlatformPrincipalContextPort; callers cannot supply or reconstruct actor identity.
     * Evaluate exact grants for the resource tuple. Missing context/grants, unknown resources,
     * and policy outages must deny. PLATFORM kind is not itself a grant.
     */
    Uni<AccessDecision> authorize(PlatformAccessRequest request);
}
