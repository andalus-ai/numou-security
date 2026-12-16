package tech.kayys.numou.security.password.argon2;

import org.bouncycastle.crypto.PasswordConverter;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import tech.kayys.numou.security.domain.authentication.PasswordHash;
import tech.kayys.numou.security.spi.port.PasswordCredentialPort;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Argon2id v1.3 password credential adapter using the PHC string format.
 *
 * <p>The default policy matches the OWASP Password Storage Cheat Sheet
 * baseline: 19 MiB memory, two iterations and one lane. Tune the policy on
 * production-class hardware before deployment.
 *
 * <p>Encoded cost parameters are untrusted input. Verification applies strict
 * resource bounds before invoking Argon2 to prevent attacker-controlled
 * hashes from requesting unbounded memory or CPU.
 */
public final class Argon2idPasswordCredentialAdapter implements PasswordCredentialPort {

    public static final int DEFAULT_MEMORY_KIB = 19 * 1024;
    public static final int DEFAULT_ITERATIONS = 2;
    public static final int DEFAULT_PARALLELISM = 1;

    private static final int SALT_LENGTH = 16;
    private static final int HASH_LENGTH = 32;
    private static final int MIN_MEMORY_KIB = 8 * 1024;
    private static final int MAX_MEMORY_KIB = 64 * 1024;
    private static final int MAX_ITERATIONS = 10;
    private static final int MAX_PARALLELISM = 8;
    private static final Pattern PHC_PATTERN = Pattern.compile(
            "^\\$argon2id\\$v=19\\$m=(\\d+),t=(\\d+),p=(\\d+)\\$([A-Za-z0-9+/]+)\\$([A-Za-z0-9+/]+)$");

    private final int memoryKiB;
    private final int iterations;
    private final int parallelism;
    private final SecureRandom secureRandom;

    public Argon2idPasswordCredentialAdapter() {
        this(DEFAULT_MEMORY_KIB, DEFAULT_ITERATIONS, DEFAULT_PARALLELISM, new SecureRandom());
    }

    public Argon2idPasswordCredentialAdapter(int memoryKiB, int iterations, int parallelism) {
        this(memoryKiB, iterations, parallelism, new SecureRandom());
    }

    Argon2idPasswordCredentialAdapter(
            int memoryKiB,
            int iterations,
            int parallelism,
            SecureRandom secureRandom
    ) {
        validateParameters(memoryKiB, iterations, parallelism);
        this.memoryKiB = memoryKiB;
        this.iterations = iterations;
        this.parallelism = parallelism;
        this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom cannot be null");
    }

    @Override
    public PasswordHash hash(char[] rawPassword) {
        Objects.requireNonNull(rawPassword, "raw password cannot be null");
        byte[] salt = new byte[SALT_LENGTH];
        secureRandom.nextBytes(salt);
        byte[] derived = null;
        try {
            derived = derive(rawPassword, salt, memoryKiB, iterations, parallelism);
            String encoded = "$argon2id$v=19$m=" + memoryKiB
                    + ",t=" + iterations + ",p=" + parallelism
                    + "$" + Base64.getEncoder().withoutPadding().encodeToString(salt)
                    + "$" + Base64.getEncoder().withoutPadding().encodeToString(derived);
            return new PasswordHash(encoded);
        } finally {
            Arrays.fill(salt, (byte) 0);
            if (derived != null) {
                Arrays.fill(derived, (byte) 0);
            }
        }
    }

    @Override
    public boolean verify(char[] candidate, PasswordHash existingHash) {
        Objects.requireNonNull(candidate, "candidate password cannot be null");
        Objects.requireNonNull(existingHash, "existing password hash cannot be null");

        ParsedHash parsed = parse(existingHash.encoded());
        if (parsed == null) {
            return false;
        }

        byte[] actual = null;
        try {
            actual = derive(candidate, parsed.salt(), parsed.memoryKiB(),
                    parsed.iterations(), parsed.parallelism());
            return MessageDigest.isEqual(actual, parsed.digest());
        } finally {
            if (actual != null) {
                Arrays.fill(actual, (byte) 0);
            }
            parsed.clear();
        }
    }

    @Override
    public boolean needsRehash(PasswordHash existingHash) {
        Objects.requireNonNull(existingHash, "existing password hash cannot be null");
        ParsedHash parsed = parse(existingHash.encoded());
        if (parsed == null) {
            return true;
        }

        try {
            return parsed.memoryKiB() < memoryKiB
                    || parsed.iterations() < iterations
                    || parsed.parallelism() < parallelism;
        } finally {
            parsed.clear();
        }
    }

    private static byte[] derive(
            char[] password,
            byte[] salt,
            int memory,
            int passes,
            int lanes
    ) {
        byte[] output = new byte[HASH_LENGTH];
        byte[] passwordBytes = null;
        Argon2Parameters.Builder builder = null;
        Argon2Parameters parameters = null;

        try {
            passwordBytes = PasswordConverter.UTF8.convert(password);
            builder = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                    .withSalt(salt)
                    .withMemoryAsKB(memory)
                    .withIterations(passes)
                    .withParallelism(lanes);
            parameters = builder.build();

            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(parameters);
            generator.generateBytes(passwordBytes, output);
            return output;
        } catch (RuntimeException failure) {
            Arrays.fill(output, (byte) 0);
            throw failure;
        } finally {
            if (passwordBytes != null) {
                Arrays.fill(passwordBytes, (byte) 0);
            }
            if (builder != null) {
                builder.clear();
            }
            if (parameters != null) {
                parameters.clear();
            }
        }
    }

    private static ParsedHash parse(String encoded) {
        if (encoded == null || encoded.length() > 512) {
            return null;
        }

        Matcher matcher = PHC_PATTERN.matcher(encoded);
        if (!matcher.matches()) {
            return null;
        }

        try {
            int memory = Integer.parseInt(matcher.group(1));
            int passes = Integer.parseInt(matcher.group(2));
            int lanes = Integer.parseInt(matcher.group(3));
            validateParameters(memory, passes, lanes);

            byte[] salt = Base64.getDecoder().decode(matcher.group(4));
            byte[] digest = Base64.getDecoder().decode(matcher.group(5));
            if (salt.length != SALT_LENGTH || digest.length != HASH_LENGTH) {
                Arrays.fill(salt, (byte) 0);
                Arrays.fill(digest, (byte) 0);
                return null;
            }
            return new ParsedHash(memory, passes, lanes, salt, digest);
        } catch (IllegalArgumentException malformed) {
            return null;
        }
    }

    private static void validateParameters(int memory, int passes, int lanes) {
        if (lanes < 1 || lanes > MAX_PARALLELISM) {
            throw new IllegalArgumentException("Argon2 parallelism is outside the supported range");
        }
        if (passes < 1 || passes > MAX_ITERATIONS) {
            throw new IllegalArgumentException("Argon2 iterations are outside the supported range");
        }
        if (memory < Math.max(MIN_MEMORY_KIB, 8 * lanes) || memory > MAX_MEMORY_KIB) {
            throw new IllegalArgumentException("Argon2 memory is outside the supported range");
        }
    }

    private record ParsedHash(
            int memoryKiB,
            int iterations,
            int parallelism,
            byte[] salt,
            byte[] digest
    ) {
        private void clear() {
            Arrays.fill(salt, (byte) 0);
            Arrays.fill(digest, (byte) 0);
        }
    }
}
