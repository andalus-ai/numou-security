package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authorization.PlatformGrant;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Strongly-consistent persistence boundary for explicit platform grants. */
public interface PlatformGrantStorePort {
    Uni<List<PlatformGrant>> findApplicable(PrincipalId principalId, String permission, String resourceType, String resourceId, Instant at);
    Uni<Void> create(PlatformGrant grant);
    /** False means missing, already revoked or concurrently changed. */
    Uni<Boolean> revoke(UUID grantId, long expectedVersion, Instant revokedAt, String revokedBy);
}
