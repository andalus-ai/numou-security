package tech.kayys.numou.security.credential.crypto;

import jakarta.enterprise.context.ApplicationScoped;
import tech.kayys.numou.security.credential.domain.CredentialDigest;
import tech.kayys.numou.security.credential.domain.CredentialPurpose;
import tech.kayys.numou.security.credential.domain.CredentialResource;
import tech.kayys.numou.security.credential.spi.CredentialDigestKeyProvider;
import tech.kayys.numou.security.credential.spi.CredentialDigestPort;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Objects;

/**
 * Versioned HMAC-SHA-256 adapter. Every variable-length field is encoded with
 * DataOutputStream's length-prefixed UTF representation to avoid delimiter
 * ambiguity. The managed key provider is the only source of key material.
 */
@ApplicationScoped
public class HmacSha256CredentialDigestAdapter implements CredentialDigestPort {
    private static final String HMAC = "HmacSHA256";
    private final CredentialDigestKeyProvider keys;
    private final int activeKeyVersion;

    public HmacSha256CredentialDigestAdapter(CredentialDigestKeyProvider keys) {
        this(keys, -1);
    }

    /**
     * The runtime constructor obtains the active version from a deployment
     * provider; a positive version must be supplied by the managed provider.
     * This overload supports deterministic tests and explicit deployment wiring.
     */
    HmacSha256CredentialDigestAdapter(CredentialDigestKeyProvider keys, int activeKeyVersion) {
        this.keys = Objects.requireNonNull(keys, "credential digest key provider is required");
        this.activeKeyVersion = activeKeyVersion;
    }

    @Override
    public int activeKeyVersion() {
        if (activeKeyVersion < 1) {
            throw new IllegalStateException("active capability credential digest key version is not configured");
        }
        return activeKeyVersion;
    }

    @Override
    public CredentialDigest digest(String secret, String credentialId, CredentialPurpose purpose,
                                   CredentialResource resource, int keyVersion) {
        if (secret == null || !secret.matches("[A-Za-z0-9_-]{43}"))
            throw new IllegalArgumentException("credential secret has an invalid format");
        if (credentialId == null || credentialId.isBlank())
            throw new IllegalArgumentException("credential id is required");
        Objects.requireNonNull(purpose, "purpose is required");
        Objects.requireNonNull(resource, "resource is required");
        if (keyVersion < 1) throw new IllegalArgumentException("key version must be positive");

        byte[] key = keys.keyForVersion(keyVersion);
        byte[] input = null;
        try {
            if (key == null || key.length < 32)
                throw new IllegalStateException("managed credential digest key must contain at least 256 bits");
            input = canonicalInput(keyVersion, secret, credentialId, purpose, resource);
            Mac mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(key, HMAC));
            return new CredentialDigest(mac.doFinal(input));
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException("capability credential digest operation failed", e);
        } finally {
            if (key != null) Arrays.fill(key, (byte) 0);
            if (input != null) Arrays.fill(input, (byte) 0);
        }
    }

    private static byte[] canonicalInput(int keyVersion, String secret, String credentialId,
                                         CredentialPurpose purpose, CredentialResource resource)
            throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(256);
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.writeInt(1); // canonical digest input format
            out.writeInt(keyVersion);
            out.writeUTF(credentialId);
            out.writeLong(resource.tenantId().getMostSignificantBits());
            out.writeLong(resource.tenantId().getLeastSignificantBits());
            out.writeUTF(purpose.value());
            out.writeUTF(resource.resourceType());
            out.writeUTF(resource.resourceId());
            out.write(secret.getBytes(StandardCharsets.US_ASCII));
        }
        return bytes.toByteArray();
    }
}
