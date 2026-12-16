package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authentication.CredentialSubjectId;
import tech.kayys.numou.security.domain.authentication.PasswordCredential;
import tech.kayys.numou.security.domain.authentication.PasswordHash;

import java.time.Instant;
import java.util.Optional;

/**
 * Security-owned persistence boundary for password credentials.
 *
 * <p>Implementations must participate in the caller's unit of work when
 * composed with another capability in the same database. Hash replacement
 * uses compare-and-set semantics so a stale login cannot overwrite a
 * concurrent password change.</p>
 */
public interface PasswordCredentialStorePort {

    Uni<Optional<PasswordCredential>> findBySubjectId(CredentialSubjectId subjectId);

    /** Creates the first password credential for a subject; duplicates fail. */
    Uni<Void> create(PasswordCredential credential);

    /**
     * Replaces the hash only when the stored version equals expectedVersion.
     * Returns false when another operation changed the credential first.
     */
    Uni<Boolean> replaceHashIfVersion(
            CredentialSubjectId subjectId,
            long expectedVersion,
            PasswordHash replacement,
            Instant updatedAt
    );
}
