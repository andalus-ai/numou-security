package tech.kayys.numou.security.domain.authentication;

import java.time.Instant;
import java.util.Objects;

/**
 * Security-owned password credential state. The subject is an opaque identity
 * reference; Security never owns or duplicates the canonical user record.
 */
public record PasswordCredential(
        CredentialSubjectId subjectId,
        PasswordHash passwordHash,
        long version,
        Instant createdAt,
        Instant updatedAt
) {
    public PasswordCredential {
        Objects.requireNonNull(subjectId, "subjectId cannot be null");
        Objects.requireNonNull(passwordHash, "passwordHash cannot be null");
        Objects.requireNonNull(createdAt, "createdAt cannot be null");
        Objects.requireNonNull(updatedAt, "updatedAt cannot be null");
        if (version < 0) {
            throw new IllegalArgumentException("credential version cannot be negative");
        }
        if (updatedAt.isBefore(createdAt)) {
            throw new IllegalArgumentException("updatedAt cannot be before createdAt");
        }
    }

    public static PasswordCredential create(
            CredentialSubjectId subjectId,
            PasswordHash passwordHash,
            Instant createdAt
    ) {
        return new PasswordCredential(subjectId, passwordHash, 0, createdAt, createdAt);
    }

    @Override
    public String toString() {
        return "PasswordCredential[subjectId=" + subjectId + ", version=" + version + ", passwordHash=REDACTED]";
    }
}
