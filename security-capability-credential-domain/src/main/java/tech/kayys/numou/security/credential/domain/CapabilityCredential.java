package tech.kayys.numou.security.credential.domain;

import java.time.Instant;
import java.util.Objects;

/** Persistable credential metadata. It intentionally contains no bearer secret. */
public record CapabilityCredential(
        CapabilityCredentialId id,
        CredentialResource resource,
        CredentialPurpose purpose,
        CredentialDigest digest,
        int digestKeyVersion,
        Instant issuedAt,
        Instant expiresAt,
        Instant revokedAt) {
    public CapabilityCredential {
        Objects.requireNonNull(id, "id is required");
        Objects.requireNonNull(resource, "resource is required");
        Objects.requireNonNull(purpose, "purpose is required");
        Objects.requireNonNull(digest, "digest is required");
        if (digestKeyVersion < 1) throw new IllegalArgumentException("digestKeyVersion must be positive");
        Objects.requireNonNull(issuedAt, "issuedAt is required");
        Objects.requireNonNull(expiresAt, "expiresAt is required");
        if (!expiresAt.isAfter(issuedAt)) throw new IllegalArgumentException("expiresAt must be after issuedAt");
        if (revokedAt != null && revokedAt.isBefore(issuedAt))
            throw new IllegalArgumentException("revokedAt cannot be before issuedAt");
    }
    public boolean usableAt(Instant now) {
        return revokedAt == null && expiresAt.isAfter(now);
    }
    public CapabilityCredential revokeAt(Instant at) {
        Objects.requireNonNull(at, "at is required");
        if (revokedAt != null) return this;
        return new CapabilityCredential(id, resource, purpose, digest, digestKeyVersion, issuedAt, expiresAt, at);
    }
    @Override public String toString() {
        return "CapabilityCredential[id=" + id + ", resource=" + resource + ", purpose=" + purpose
                + ", digest=[REDACTED], digestKeyVersion=" + digestKeyVersion
                + ", issuedAt=" + issuedAt + ", expiresAt=" + expiresAt
                + ", revokedAt=" + revokedAt + "]";
    }
}
