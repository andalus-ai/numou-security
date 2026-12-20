package tech.kayys.numou.security.credential.spi;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.credential.domain.CapabilityCredential;
import tech.kayys.numou.security.credential.domain.CapabilityCredentialId;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/** Persistence contract. Every read/write is tenant-scoped and revoke is idempotent. */
public interface CapabilityCredentialRepositoryPort {
    Uni<Void> create(CapabilityCredential credential);
    Uni<Optional<CapabilityCredential>> find(UUID tenantId, CapabilityCredentialId id);
    /**
     * Linearization check after digest verification. Must serialize with revoke
     * for this row (for PostgreSQL, lock the tenant-scoped row) and return true
     * only while it remains active and unexpired at the supplied instant.
     */
    Uni<Boolean> confirmUsable(UUID tenantId, CapabilityCredentialId id, Instant now);
    /** Returns false when no tenant-scoped credential exists; repeated revocation returns true. */
    Uni<Boolean> revoke(UUID tenantId, CapabilityCredentialId id, Instant revokedAt);
}
