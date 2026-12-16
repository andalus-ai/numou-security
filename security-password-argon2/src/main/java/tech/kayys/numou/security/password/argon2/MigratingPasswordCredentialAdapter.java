package tech.kayys.numou.security.password.argon2;

import tech.kayys.numou.security.domain.authentication.PasswordHash;
import tech.kayys.numou.security.password.bcrypt.BCryptPasswordCredentialAdapter;
import tech.kayys.numou.security.spi.port.PasswordCredentialPort;

import java.util.Objects;

/**
 * Writes new credentials using Argon2id, while continuing to verify legacy
 * Identity BCrypt hashes during the gradual migration window.
 *
 * <p>Every successfully verified BCrypt hash is eligible for upgrade. The
 * caller must persist the replacement atomically at the credential-owning
 * persistence boundary after successful verification.
 */
public final class MigratingPasswordCredentialAdapter implements PasswordCredentialPort {

    private static final String ARGON2ID_PREFIX = "$argon2id$";
    private static final String BCRYPT_PREFIX = "$2a$";

    private final Argon2idPasswordCredentialAdapter argon2;
    private final BCryptPasswordCredentialAdapter bcrypt;

    public MigratingPasswordCredentialAdapter(
            Argon2idPasswordCredentialAdapter argon2,
            BCryptPasswordCredentialAdapter bcrypt
    ) {
        this.argon2 = Objects.requireNonNull(argon2, "argon2 adapter cannot be null");
        this.bcrypt = Objects.requireNonNull(bcrypt, "bcrypt adapter cannot be null");
    }

    @Override
    public PasswordHash hash(char[] rawPassword) {
        return argon2.hash(rawPassword);
    }

    @Override
    public boolean verify(char[] candidate, PasswordHash existingHash) {
        Objects.requireNonNull(candidate, "candidate password cannot be null");
        Objects.requireNonNull(existingHash, "existing password hash cannot be null");
        String encoded = existingHash.encoded();
        if (encoded.startsWith(ARGON2ID_PREFIX)) {
            return argon2.verify(candidate, existingHash);
        }
        if (encoded.startsWith(BCRYPT_PREFIX)) {
            return bcrypt.verify(candidate, existingHash);
        }
        return false;
    }

    @Override
    public boolean needsRehash(PasswordHash existingHash) {
        Objects.requireNonNull(existingHash, "existing password hash cannot be null");
        String encoded = existingHash.encoded();
        if (encoded.startsWith(BCRYPT_PREFIX)) {
            return true;
        }
        if (encoded.startsWith(ARGON2ID_PREFIX)) {
            return argon2.needsRehash(existingHash);
        }
        return true;
    }
}
