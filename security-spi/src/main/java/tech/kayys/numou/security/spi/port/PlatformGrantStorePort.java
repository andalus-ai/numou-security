package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authorization.PlatformGrant;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Strongly-consistent persistence boundary for explicit platform grants.
 *
 * Mutation actor provenance is resolved by the trusted implementation from
 * CurrentPlatformPrincipalContextPort; callers cannot submit actor identity.
 */
public interface PlatformGrantStorePort {
    Uni<List<PlatformGrant>> findApplicable(PrincipalId principalId, String permission, String resourceType, String resourceId, Instant at);
    /** Creates the grant and its immutable GRANTED event atomically. */
    Uni<Void> create(PlatformGrant grant, String reason);
    /** False means missing, already revoked or concurrently changed. */
    Uni<Boolean> revoke(UUID grantId, long expectedVersion, String reason);
}
