package tech.kayys.numou.security.password.bcrypt;

import org.mindrot.jbcrypt.BCrypt;
import tech.kayys.numou.security.domain.authentication.PasswordHash;
import tech.kayys.numou.security.spi.port.PasswordCredentialPort;

import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * BCrypt adapter retained for compatibility with the existing Identity
 * jBCrypt hashes. This adapter is deliberately independent of Quarkus/CDI.
 *
 * <p>The configured work factor is a minimum target: successful verification
 * of a lower-cost hash can be followed by a hash upgrade. A higher-cost hash
 * is never downgraded.
 *
 * <p>Callers own and should clear the supplied char arrays in a finally block.
 * The jBCrypt API accepts String values, so this adapter necessarily creates a
 * short-lived immutable String while hashing or verifying.
 */
public final class BCryptPasswordCredentialAdapter implements PasswordCredentialPort {

    private static final int MIN_WORK_FACTOR = 4;
    private static final int MAX_WORK_FACTOR = 30;
    private static final Pattern BCRYPT_2A = Pattern.compile(
            "^\\$2a\\$(\\d{2})\\$[./A-Za-z0-9]{53}$");

    private final int targetWorkFactor;

    public BCryptPasswordCredentialAdapter(int targetWorkFactor) {
        if (targetWorkFactor < MIN_WORK_FACTOR || targetWorkFactor > MAX_WORK_FACTOR) {
            throw new IllegalArgumentException(
                    "BCrypt work factor must be between " + MIN_WORK_FACTOR + " and " + MAX_WORK_FACTOR);
        }
        this.targetWorkFactor = targetWorkFactor;
    }

    @Override
    public PasswordHash hash(char[] rawPassword) {
        Objects.requireNonNull(rawPassword, "raw password cannot be null");
        String password = new String(rawPassword);
        return new PasswordHash(BCrypt.hashpw(password, BCrypt.gensalt(targetWorkFactor)));
    }

    @Override
    public boolean verify(char[] candidate, PasswordHash existingHash) {
        Objects.requireNonNull(candidate, "candidate password cannot be null");
        Objects.requireNonNull(existingHash, "existing password hash cannot be null");

        if (!isSupportedHash(existingHash.encoded())) {
            return false;
        }

        try {
            return BCrypt.checkpw(new String(candidate), existingHash.encoded());
        } catch (IllegalArgumentException malformedHash) {
            // Malformed or unsupported persisted hashes must never authenticate.
            return false;
        }
    }

    @Override
    public boolean needsRehash(PasswordHash existingHash) {
        Objects.requireNonNull(existingHash, "existing password hash cannot be null");
        Matcher matcher = BCRYPT_2A.matcher(existingHash.encoded());
        if (!matcher.matches()) {
            return true;
        }

        int existingWorkFactor = Integer.parseInt(matcher.group(1));
        return existingWorkFactor < MIN_WORK_FACTOR
                || existingWorkFactor > MAX_WORK_FACTOR
                || existingWorkFactor < targetWorkFactor;
    }

    private static boolean isSupportedHash(String encoded) {
        Matcher matcher = BCRYPT_2A.matcher(encoded);
        if (!matcher.matches()) {
            return false;
        }
        int workFactor = Integer.parseInt(matcher.group(1));
        return workFactor >= MIN_WORK_FACTOR && workFactor <= MAX_WORK_FACTOR;
    }
}
