package tech.kayys.numou.security.credential.postgres;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.persistence.LockModeType;
import tech.kayys.numou.security.credential.domain.CapabilityCredential;
import tech.kayys.numou.security.credential.domain.CapabilityCredentialId;
import tech.kayys.numou.security.credential.domain.CredentialDigest;
import tech.kayys.numou.security.credential.domain.CredentialPurpose;
import tech.kayys.numou.security.credential.domain.CredentialResource;
import tech.kayys.numou.security.credential.spi.CapabilityCredentialRepositoryPort;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Canonical repository adapter for the dedicated capability-credential model.
 *
 * <p>Reuses the existing V203 storage table. It deliberately stores only
 * credential metadata and a versioned keyed digest; bearer material never
 * crosses this persistence boundary.</p>
 */
@ApplicationScoped
public class PostgresCapabilityCredentialRepositoryAdapter
        implements CapabilityCredentialRepositoryPort {

    @Override
    public Uni<Void> create(CapabilityCredential credential) {
        Objects.requireNonNull(credential, "credential is required");
        return Panache.withTransaction(() -> Panache.getSession().chain(session -> {
            CapabilityCredentialEntity row = new CapabilityCredentialEntity();
            row.reference = credential.id().value();
            row.tenantId = credential.resource().tenantId();
            row.purpose = credential.purpose().value();
            row.resourceType = credential.resource().resourceType();
            row.resourceId = credential.resource().resourceId();
            row.keyVersion = credential.digestKeyVersion();
            row.secretDigest = credential.digest().value();
            row.expiresAt = credential.expiresAt();
            row.createdAt = credential.issuedAt();
            row.revokedAt = credential.revokedAt();
            return session.persist(row).replaceWithVoid();
        }));
    }

    @Override
    public Uni<Optional<CapabilityCredential>> find(UUID tenantId, CapabilityCredentialId id) {
        Objects.requireNonNull(tenantId, "tenantId is required");
        Objects.requireNonNull(id, "id is required");
        return Panache.withSession(() -> Panache.getSession().chain(session ->
                session.createSelectionQuery("""
                        from CapabilityCredentialEntity c
                        where c.reference = :reference and c.tenantId = :tenant
                        """, CapabilityCredentialEntity.class)
                        .setParameter("reference", id.value())
                        .setParameter("tenant", tenantId)
                        .getSingleResultOrNull()
                        .map(row -> Optional.ofNullable(row).map(this::toDomain))));
    }

    /**
     * This row lock is the validation linearization point. Revoke takes the
     * same lock, so a resolve that completes its confirmation after a
     * committed revoke cannot report the credential as usable.
     */
    @Override
    public Uni<Boolean> confirmUsable(UUID tenantId, CapabilityCredentialId id, Instant now) {
        Objects.requireNonNull(tenantId, "tenantId is required");
        Objects.requireNonNull(id, "id is required");
        Objects.requireNonNull(now, "now is required");
        return Panache.withTransaction(() -> Panache.getSession().chain(session ->
                session.find(CapabilityCredentialEntity.class, id.value(), LockModeType.PESSIMISTIC_WRITE)
                        .map(row -> row != null
                                && row.tenantId.equals(tenantId)
                                && row.revokedAt == null
                                && row.expiresAt.isAfter(now))));
    }

    @Override
    public Uni<Boolean> revoke(UUID tenantId, CapabilityCredentialId id, Instant revokedAt) {
        Objects.requireNonNull(tenantId, "tenantId is required");
        Objects.requireNonNull(id, "id is required");
        Objects.requireNonNull(revokedAt, "revokedAt is required");
        return Panache.withTransaction(() -> Panache.getSession().chain(session ->
                session.find(CapabilityCredentialEntity.class, id.value(), LockModeType.PESSIMISTIC_WRITE)
                        .flatMap(row -> {
                            if (row == null || !row.tenantId.equals(tenantId)) {
                                return Uni.createFrom().item(false);
                            }
                            if (row.revokedAt == null) {
                                row.revokedAt = revokedAt;
                                return session.flush().replaceWith(true);
                            }
                            return Uni.createFrom().item(true);
                        })));
    }

    private CapabilityCredential toDomain(CapabilityCredentialEntity row) {
        return new CapabilityCredential(
                CapabilityCredentialId.of(row.reference),
                new CredentialResource(row.tenantId, row.resourceType, row.resourceId),
                new CredentialPurpose(row.purpose),
                new CredentialDigest(row.secretDigest),
                row.keyVersion,
                row.createdAt,
                row.expiresAt,
                row.revokedAt);
    }
}
