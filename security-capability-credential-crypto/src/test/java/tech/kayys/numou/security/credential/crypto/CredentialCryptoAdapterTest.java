package tech.kayys.numou.security.credential.crypto;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.credential.domain.CredentialPurpose;
import tech.kayys.numou.security.credential.domain.CredentialResource;
import tech.kayys.numou.security.credential.spi.CredentialDigestKeyProvider;

import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class CredentialCryptoAdapterTest {
    private static final String SECRET = "A".repeat(43);
    private static final String ID = "d7d2f2a2-5d9e-4d70-a67b-b79f87f9e54e";
    private static final CredentialPurpose PURPOSE = new CredentialPurpose("survey:respondent-session");
    private static final CredentialResource RESOURCE = new CredentialResource(
            UUID.fromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
            "survey-distribution-link", "link-123");

    @Test
    void digestIsDeterministicAndBoundToEveryCredentialDimension() {
        var adapter = new HmacSha256CredentialDigestAdapter(new TestKeys());
        var first = adapter.digest(SECRET, ID, PURPOSE, RESOURCE, 3);
        var repeated = adapter.digest(SECRET, ID, PURPOSE, RESOURCE, 3);
        assertEquals(first, repeated);

        assertNotEquals(first, adapter.digest(SECRET, ID, PURPOSE,
                new CredentialResource(UUID.randomUUID(), RESOURCE.resourceType(), RESOURCE.resourceId()), 3));
        assertNotEquals(first, adapter.digest(SECRET, ID, PURPOSE,
                new CredentialResource(RESOURCE.tenantId(), RESOURCE.resourceType(), "other"), 3));
        assertNotEquals(first, adapter.digest(SECRET, ID, new CredentialPurpose("survey:other"),
                RESOURCE, 3));
        assertNotEquals(first, adapter.digest(SECRET, "another-id", PURPOSE, RESOURCE, 3));
        assertNotEquals(first, adapter.digest(SECRET, ID, PURPOSE, RESOURCE, 4));
    }

    @Test
    void activeKeyVersionComesFromManagedProvider() {
        assertEquals(3, new HmacSha256CredentialDigestAdapter(new TestKeys()).activeKeyVersion());
        CredentialDigestKeyProvider invalid = new CredentialDigestKeyProvider() {
            public int activeKeyVersion() { return 0; }
            public byte[] keyForVersion(int version) { return new byte[32]; }
        };
        assertThrows(IllegalStateException.class,
                () -> new HmacSha256CredentialDigestAdapter(invalid).activeKeyVersion());
    }

    @Test
    void rejectsMissingWeakOrInvalidVersionedKeys() {
        CredentialDigestKeyProvider missing = new CredentialDigestKeyProvider() {
            public int activeKeyVersion() { return 1; }
            public byte[] keyForVersion(int version) { return null; }
        };
        CredentialDigestKeyProvider weak = new CredentialDigestKeyProvider() {
            public int activeKeyVersion() { return 1; }
            public byte[] keyForVersion(int version) { return new byte[31]; }
        };
        assertThrows(IllegalStateException.class, () -> new HmacSha256CredentialDigestAdapter(missing)
                .digest(SECRET, ID, PURPOSE, RESOURCE, 1));
        assertThrows(IllegalStateException.class, () -> new HmacSha256CredentialDigestAdapter(weak)
                .digest(SECRET, ID, PURPOSE, RESOURCE, 1));
        assertThrows(IllegalArgumentException.class, () -> new HmacSha256CredentialDigestAdapter(new TestKeys())
                .digest("bad", ID, PURPOSE, RESOURCE, 3));
    }

    @Test
    void generatorProducesUnique256BitBase64UrlSecrets() {
        var generator = new SecureCredentialSecretGeneratorAdapter();
        String first = generator.generateSecret();
        String second = generator.generateSecret();
        assertEquals(43, first.length());
        assertEquals(43, second.length());
        assertNotEquals(first, second);
        assertArrayEquals(new byte[32], new byte[Base64.getUrlDecoder().decode(first).length]);
        assertEquals(32, Base64.getUrlDecoder().decode(second).length);
        assertTrue(first.matches("[A-Za-z0-9_-]{43}"));
    }

    private static final class TestKeys implements CredentialDigestKeyProvider {
        private final byte[] key = new byte[32];
        private TestKeys() { Arrays.fill(key, (byte) 0x5a); }
        public int activeKeyVersion() { return 3; }
        public byte[] keyForVersion(int version) {
            if (version != 3 && version != 4) throw new IllegalArgumentException("unknown key version");
            return key.clone();
        }
    }
}
