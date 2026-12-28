package tech.kayys.numou.security.credential.crypto;

import jakarta.enterprise.context.ApplicationScoped;
import tech.kayys.numou.security.credential.spi.CredentialSecretGeneratorPort;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

/** Generates exactly 256 bits of CSPRNG entropy as unpadded base64url. */
@ApplicationScoped
public class SecureCredentialSecretGeneratorAdapter implements CredentialSecretGeneratorPort {
    private final SecureRandom random;

    public SecureCredentialSecretGeneratorAdapter() {
        this(new SecureRandom());
    }

    SecureCredentialSecretGeneratorAdapter(SecureRandom random) {
        this.random = Objects.requireNonNull(random, "secure random is required");
    }

    @Override
    public String generateSecret() {
        byte[] entropy = new byte[32];
        try {
            random.nextBytes(entropy);
            String secret = Base64.getUrlEncoder().withoutPadding().encodeToString(entropy);
            if (secret.length() != 43) throw new IllegalStateException("unexpected base64url secret length");
            return secret;
        } finally {
            Arrays.fill(entropy, (byte) 0);
        }
    }
}
