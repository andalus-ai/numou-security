package tech.kayys.numou.security.domain.authentication;

import java.util.Objects;

/**
 * Opaque encoded password hash owned by the Security capability.
 *
 * <p>The value is intentionally opaque to the domain. Concrete adapters own
 * algorithm selection, parameter parsing, constant-time verification and
 * upgrade decisions. Never log or expose the encoded value.
 */
public record PasswordHash(String encoded) {

    public PasswordHash {
        Objects.requireNonNull(encoded, "encoded password hash cannot be null");
        if (encoded.isBlank()) {
            throw new IllegalArgumentException("encoded password hash cannot be blank");
        }
    }

    @Override
    public String toString() {
        return "PasswordHash[REDACTED]";
    }
}
