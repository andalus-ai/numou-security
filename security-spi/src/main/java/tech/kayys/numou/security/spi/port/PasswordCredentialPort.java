package tech.kayys.numou.security.spi.port;

import tech.kayys.numou.security.domain.authentication.PasswordHash;

/**
 * Security-owned port for password credential hashing and verification.
 *
 * <p>Implementations must use an adaptive password hashing algorithm with
 * deployment-appropriate parameters, compare hashes safely, and identify
 * hashes that should be upgraded after a successful verification. The
 * application layer must never persist raw passwords or log either argument.
 *
 * <p>Implementations should return false for a password mismatch and may
 * throw a dedicated infrastructure exception for unavailable or corrupt
 * credential infrastructure. Malformed stored hashes must not authenticate.
 */
public interface PasswordCredentialPort {

    /** Hash a new raw password using the current configured policy. */
    PasswordHash hash(char[] rawPassword);

    /** Verify a candidate password against an existing encoded hash. */
    boolean verify(char[] candidate, PasswordHash existingHash);

    /** Whether a successful verification should trigger a rehash. */
    boolean needsRehash(PasswordHash existingHash);
}
