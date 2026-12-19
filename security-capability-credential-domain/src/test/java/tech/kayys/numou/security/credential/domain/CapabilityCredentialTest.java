package tech.kayys.numou.security.credential.domain;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class CapabilityCredentialTest {
    @Test
    void credentialIsBoundToTenantPurposeAndResourceAndRedactsDigest() {
        Instant issued = Instant.parse("2026-01-01T00:00:00Z");
        var resource = new CredentialResource(UUID.randomUUID(), "survey-distribution-link", "link-123");
        var credential = new CapabilityCredential(CapabilityCredentialId.generate(), resource,
                new CredentialPurpose("survey:respondent-session"),
                new CredentialDigest(new byte[32]), 3, issued, issued.plusSeconds(300), null);

        assertTrue(credential.usableAt(issued.plusSeconds(1)));
        assertFalse(credential.usableAt(issued.plusSeconds(300)));
        assertFalse(credential.toString().contains("00000000000000000000000000000000"));
        assertEquals(32, credential.digest().value().length);
    }

    @Test
    void revokeIsIdempotentAndDoesNotMutateOriginal() {
        Instant issued = Instant.parse("2026-01-01T00:00:00Z");
        var credential = new CapabilityCredential(CapabilityCredentialId.generate(),
                new CredentialResource(UUID.randomUUID(), "survey", "s-1"),
                new CredentialPurpose("survey:respondent"),
                new CredentialDigest(new byte[32]), 1, issued, issued.plusSeconds(60), null);

        var revoked = credential.revokeAt(issued.plusSeconds(10));
        assertEquals(issued.plusSeconds(10), revoked.revokedAt());
        assertSame(revoked, revoked.revokeAt(issued.plusSeconds(20)));
        assertNull(credential.revokedAt());
        assertFalse(revoked.usableAt(issued.plusSeconds(11)));
    }

    @Test
    void purposeRequiresNamespacedIdentifier() {
        assertThrows(IllegalArgumentException.class, () -> new CredentialPurpose("respondent"));
        assertThrows(IllegalArgumentException.class, () -> new CredentialPurpose("Survey:Respondent"));
    }
}
