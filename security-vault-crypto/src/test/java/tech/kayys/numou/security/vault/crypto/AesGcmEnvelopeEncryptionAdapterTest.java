package tech.kayys.numou.security.vault.crypto;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.vault.domain.SecretId;
import tech.kayys.numou.security.vault.domain.VaultId;
import tech.kayys.numou.security.vault.spi.KeyEncryptionPort;
import tech.kayys.numou.security.vault.spi.SecretEncryptionPort;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;
import java.util.UUID;
import java.security.SecureRandom;
import java.nio.ByteBuffer;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AesGcmEnvelopeEncryptionAdapterTest {
    private static final UUID TENANT = UUID.randomUUID();
    private static final SecretEncryptionPort.EncryptionScope SCOPE =
            new SecretEncryptionPort.EncryptionScope(TENANT, VaultId.generate(), SecretId.generate(), 1);

    @Test
    void roundTripsAndUsesDifferentEnvelopeForEachEncryption() {
        InMemoryKek kek = new InMemoryKek();
        var adapter = new AesGcmEnvelopeEncryptionAdapter(kek);
        char[] input = "sensitive-token-秘密".toCharArray();
        var first = adapter.encrypt(SCOPE, input);
        var second = adapter.encrypt(SCOPE, input);
        assertFalse(Arrays.equals(first.ciphertext(), second.ciphertext()));
        char[] restored = adapter.decrypt(SCOPE, first.keyId(), first.algorithm(), first.formatVersion(), first.ciphertext());
        assertArrayEquals(input, restored);
        assertFalse(new String(first.ciphertext()).contains("sensitive-token"));
        assertEquals(2, kek.wraps);
        Arrays.fill(input, '\0');
        Arrays.fill(restored, '\0');
    }

    @Test
    void rejectsCiphertextTampering() {
        var adapter = new AesGcmEnvelopeEncryptionAdapter(new InMemoryKek());
        var payload = adapter.encrypt(SCOPE, "secret".toCharArray());
        byte[] tampered = payload.ciphertext();
        tampered[tampered.length - 1] ^= 1;
        assertThrows(SecurityException.class, () -> adapter.decrypt(
                SCOPE, payload.keyId(), payload.algorithm(), payload.formatVersion(), tampered));
    }

    @Test
    void rejectsReplayAcrossEveryEncryptionScopeDimension() {
        var adapter = new AesGcmEnvelopeEncryptionAdapter(new InMemoryKek());
        var payload = adapter.encrypt(SCOPE, "secret".toCharArray());
        List<SecretEncryptionPort.EncryptionScope> alteredScopes = List.of(
                new SecretEncryptionPort.EncryptionScope(UUID.randomUUID(),
                        SCOPE.vaultId(), SCOPE.secretId(), SCOPE.version()),
                new SecretEncryptionPort.EncryptionScope(TENANT,
                        VaultId.generate(), SCOPE.secretId(), SCOPE.version()),
                new SecretEncryptionPort.EncryptionScope(TENANT,
                        SCOPE.vaultId(), SecretId.generate(), SCOPE.version()),
                new SecretEncryptionPort.EncryptionScope(TENANT,
                        SCOPE.vaultId(), SCOPE.secretId(), SCOPE.version() + 1));
        for (var altered : alteredScopes) {
            assertThrows(SecurityException.class, () -> adapter.decrypt(altered,
                    payload.keyId(), payload.algorithm(), payload.formatVersion(), payload.ciphertext()));
        }
    }

    @Test
    void rejectsMalformedFramesBeforeCallingKms() {
        InMemoryKek kek = new InMemoryKek();
        var adapter = new AesGcmEnvelopeEncryptionAdapter(kek);
        var payload = adapter.encrypt(SCOPE, "secret".toCharArray());
        byte[] valid = payload.ciphertext();
        int wrappedLength = ByteBuffer.wrap(valid).getInt(18);
        int encryptedLengthOffset = 22 + wrappedLength;

        byte[] badMagic = valid.clone();
        badMagic[0] ^= 1;
        byte[] badNonceLength = valid.clone();
        badNonceLength[5] = 11;
        byte[] badWrappedLength = valid.clone();
        ByteBuffer.wrap(badWrappedLength).putInt(18, Integer.MAX_VALUE);
        byte[] shortCiphertextLength = valid.clone();
        ByteBuffer.wrap(shortCiphertextLength).putInt(encryptedLengthOffset, 15);
        byte[] truncatedAfterNonce = Arrays.copyOf(valid, 18);
        byte[] truncatedAfterWrappedKey = Arrays.copyOf(valid, encryptedLengthOffset);
        byte[] truncated = Arrays.copyOf(valid, valid.length - 1);
        byte[] trailing = Arrays.copyOf(valid, valid.length + 1);

        for (byte[] malformed : List.of(badMagic, badNonceLength, badWrappedLength,
                shortCiphertextLength, truncatedAfterNonce, truncatedAfterWrappedKey, truncated, trailing)) {
            assertThrows(SecurityException.class, () -> adapter.decrypt(SCOPE,
                    payload.keyId(), payload.algorithm(), payload.formatVersion(), malformed));
        }
        assertEquals(0, kek.unwraps, "the KMS must not be called until the frame is structurally valid");
    }

    @Test
    void rejectsUnknownFormatAndMalformedFrames() {
        var adapter = new AesGcmEnvelopeEncryptionAdapter(new InMemoryKek());
        assertThrows(IllegalArgumentException.class, () -> adapter.decrypt(SCOPE, "kek-v1",
                "AES/CBC/PKCS5Padding", 1, new byte[64]));
        // Unsupported metadata is rejected before parsing; malformed opaque frames
        // are deliberately normalized to SecurityException to avoid exposing parser details.
        assertThrows(SecurityException.class, () -> adapter.decrypt(SCOPE, "kek-v1",
                AesGcmEnvelopeEncryptionAdapter.ALGORITHM, 1, new byte[64]));
    }

    @Test
    void rejectsOversizedPlaintextBeforeCallingTheKms() {
        InMemoryKek kek = new InMemoryKek();
        var adapter = new AesGcmEnvelopeEncryptionAdapter(kek);
        char[] oversized = new char[5 * 1024 * 1024 + 1];
        Arrays.fill(oversized, 'x');
        assertThrows(IllegalArgumentException.class, () -> adapter.encrypt(SCOPE, oversized));
        assertEquals(0, kek.wraps, "oversized input must be rejected before KMS use");
        Arrays.fill(oversized, '\0');
    }

    @Test
    void rejectsOversizedCiphertextBeforeCallingTheKms() {
        InMemoryKek kek = new InMemoryKek();
        var adapter = new AesGcmEnvelopeEncryptionAdapter(kek);
        byte[] oversized = new byte[16 * 1024 * 1024 + 1];
        assertThrows(IllegalArgumentException.class, () -> adapter.decrypt(SCOPE, "test-kek-v1",
                AesGcmEnvelopeEncryptionAdapter.ALGORITHM, 1, oversized));
        assertEquals(0, kek.wraps, "oversized input must be rejected before KMS use");
    }

    private static final class InMemoryKek implements KeyEncryptionPort {
        private final byte[] kek = new byte[32];
        private int wraps;
        private int unwraps;
        private final SecureRandom random = new SecureRandom();
        private InMemoryKek() { Arrays.fill(kek, (byte) 7); }
        public String activeKeyId(UUID tenantId) { return "test-kek-v1"; }
        public byte[] wrap(UUID tenantId, String keyId, byte[] dataKey) {
            wraps++;
            byte[] nonce = new byte[12];
            random.nextBytes(nonce);
            byte[] encrypted = crypt(Cipher.ENCRYPT_MODE, dataKey, nonce);
            return ByteBuffer.allocate(nonce.length + encrypted.length).put(nonce).put(encrypted).array();
        }
        public byte[] unwrap(UUID tenantId, String keyId, byte[] wrappedDataKey) {
            unwraps++;
            byte[] nonce = Arrays.copyOfRange(wrappedDataKey, 0, 12);
            byte[] encrypted = Arrays.copyOfRange(wrappedDataKey, 12, wrappedDataKey.length);
            return crypt(Cipher.DECRYPT_MODE, encrypted, nonce);
        }
        private byte[] crypt(int mode, byte[] input, byte[] nonce) {
            try {
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(mode, new SecretKeySpec(kek, "AES"), new GCMParameterSpec(128, nonce));
                return cipher.doFinal(input);
            } catch (Exception e) { throw new IllegalStateException(e); }
        }
    }
}
