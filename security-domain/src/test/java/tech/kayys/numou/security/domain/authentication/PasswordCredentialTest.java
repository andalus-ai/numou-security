package tech.kayys.numou.security.domain.authentication;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class PasswordCredentialTest {

    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");

    @Test
    void createsInitialCredentialAtVersionZero() {
        var subject = CredentialSubjectId.of(UUID.randomUUID());
        var credential = PasswordCredential.create(subject, new PasswordHash("$argon2id$hash"), NOW);

        assertEquals(subject, credential.subjectId());
        assertEquals(0, credential.version());
        assertEquals(NOW, credential.createdAt());
        assertEquals(NOW, credential.updatedAt());
        assertTrue(credential.toString().contains("REDACTED"));
        assertFalse(credential.toString().contains("$argon2id$"));
    }

    @Test
    void rejectsNegativeVersionAndInvalidTimestampOrder() {
        var subject = CredentialSubjectId.of(UUID.randomUUID());
        var hash = new PasswordHash("$argon2id$hash");

        assertThrows(IllegalArgumentException.class,
                () -> new PasswordCredential(subject, hash, -1, NOW, NOW));
        assertThrows(IllegalArgumentException.class,
                () -> new PasswordCredential(subject, hash, 0, NOW, NOW.minusSeconds(1)));
    }
}
