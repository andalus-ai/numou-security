package tech.kayys.numou.security.credential.postgres;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import tech.kayys.numou.security.domain.authentication.CredentialSubjectId;
import tech.kayys.numou.security.domain.authentication.PasswordCredential;
import tech.kayys.numou.security.domain.authentication.PasswordHash;
import tech.kayys.numou.security.spi.port.PasswordCredentialStorePort;

import java.time.Instant;
import java.util.Optional;
import java.util.Objects;

/**
 * Reactive persistence adapter. Uses the active Panache session instead of
 * opening its own transaction, allowing Identity registration and credential
 * creation to commit or roll back in one host UnitOfWork.
 */
@ApplicationScoped
public class PostgresPasswordCredentialStoreAdapter implements PasswordCredentialStorePort {

    @Override
    public Uni<Optional<PasswordCredential>> findBySubjectId(CredentialSubjectId subjectId) {
        Objects.requireNonNull(subjectId, "subjectId cannot be null");
        return PasswordCredentialEntity.<PasswordCredentialEntity>findById(subjectId.value())
                .map(entity -> Optional.ofNullable(entity).map(this::toDomain));
    }

    @Override
    public Uni<Void> create(PasswordCredential credential) {
        Objects.requireNonNull(credential, "credential cannot be null");
        return Panache.getSession()
                .chain(session -> {
                    var entity = new PasswordCredentialEntity();
                    entity.subjectId = credential.subjectId().value();
                    entity.passwordHash = credential.passwordHash().encoded();
                    entity.version = credential.version();
                    entity.createdAt = credential.createdAt();
                    entity.updatedAt = credential.updatedAt();
                    return session.persist(entity).replaceWithVoid();
                });
    }

    @Override
    public Uni<Boolean> replaceHashIfVersion(
            CredentialSubjectId subjectId,
            long expectedVersion,
            PasswordHash replacement,
            Instant updatedAt
    ) {
        Objects.requireNonNull(subjectId, "subjectId cannot be null");
        Objects.requireNonNull(replacement, "replacement cannot be null");
        Objects.requireNonNull(updatedAt, "updatedAt cannot be null");
        if (expectedVersion < 0) {
            return Uni.createFrom().failure(new IllegalArgumentException("expectedVersion cannot be negative"));
        }
        return Panache.getSession().chain(session ->
                session.createMutationQuery("""
                        UPDATE PasswordCredentialEntity
                           SET passwordHash = :passwordHash,
                               version = version + 1,
                               updatedAt = :updatedAt
                         WHERE subjectId = :subjectId
                           AND version = :expectedVersion
                        """)
                        .setParameter("passwordHash", replacement.encoded())
                        .setParameter("updatedAt", updatedAt)
                        .setParameter("subjectId", subjectId.value())
                        .setParameter("expectedVersion", expectedVersion)
                        .executeUpdate()
                        .map(updated -> updated == 1)
        );
    }

    private PasswordCredential toDomain(PasswordCredentialEntity entity) {
        return new PasswordCredential(
                CredentialSubjectId.of(entity.subjectId),
                new PasswordHash(entity.passwordHash),
                entity.version,
                entity.createdAt,
                entity.updatedAt
        );
    }
}
