package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.capability.CapabilityCredentialBinding;
import tech.kayys.numou.security.domain.capability.CapabilityCredentialReference;
import tech.kayys.numou.security.domain.capability.IssuedCapabilityCredential;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/**
 * Security-owned lifecycle for opaque, purpose- and resource-bound bearer
 * capabilities. Implementations store only a keyed, versioned digest of the
 * bearer secret; raw secrets and reversible encryption are forbidden.
 */
public interface CapabilityCredentialPort {
    /**
     * Issues at least 256 bits of CSPRNG entropy. The raw secret is returned
     * once and must not be persisted. The binding is created from trusted
     * server-side context, never directly from a request body.
     */
    Uni<IssuedCapabilityCredential> issue(CapabilityCredentialBinding binding);

    /**
     * Resolves a presented secret only when its digest, tenant, purpose,
     * resource type, resource id, active status and expiry all match.
     * The caller owns and must clear {@code presentedSecret}.
     */
    Uni<Optional<CapabilityCredentialReference>> resolve(
            char[] presentedSecret, UUID tenantId, String purpose,
            String resourceType, String resourceId, Instant now);

    /** Idempotently revokes the exact tenant/purpose/reference tuple. */
    Uni<Void> revoke(UUID tenantId, String purpose,
                     CapabilityCredentialReference reference, Instant revokedAt);
}
