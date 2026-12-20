package tech.kayys.numou.security.domain.capability;

import java.time.Instant;
import java.util.Objects;

/**
 * One-time issuance result. The bearer secret is returned only to the issuer
 * and must never be persisted or logged. Callers should clear the returned
 * mutable array after delivering it to the intended recipient.
 */
public final class IssuedCapabilityCredential {
    private final CapabilityCredentialReference reference;
    private final char[] secret;
    private final Instant expiresAt;

    public IssuedCapabilityCredential(CapabilityCredentialReference reference, char[] secret, Instant expiresAt) {
        this.reference = Objects.requireNonNull(reference, "reference is required");
        Objects.requireNonNull(secret, "secret is required");
        if (secret.length < 43 || secret.length > 256) {
            throw new IllegalArgumentException("secret must contain 43..256 characters");
        }
        this.secret = secret.clone();
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt is required");
    }

    public CapabilityCredentialReference reference() { return reference; }
    public char[] secret() { return secret.clone(); }
    public Instant expiresAt() { return expiresAt; }

    @Override
    public String toString() {
        return "IssuedCapabilityCredential[reference=" + reference + ", secret=<redacted>, expiresAt=" + expiresAt + "]";
    }
}
