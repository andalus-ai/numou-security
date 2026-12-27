package tech.kayys.numou.security.domain.authorization;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class PlatformPrincipalEnrollmentTest {
    private static final Instant START = Instant.parse("2026-01-01T00:00:00Z");
    private static final PlatformPrincipalEnrollment BASE = new PlatformPrincipalEnrollment(
            UUID.randomUUID(), PrincipalId.generate(), "https://issuer.example", "CaseSensitiveSubject",
            List.of("numou-platform"), "phishing-resistant", PlatformPrincipalEnrollmentStatus.ACTIVE,
            START, START.plusSeconds(3600), "evidence:enrollment-1", 0);

    @Test
    void exactIssuerSubjectAndAudienceArePreserved() {
        assertEquals("https://issuer.example", BASE.issuer());
        assertEquals("CaseSensitiveSubject", BASE.subject());
        assertEquals(List.of("numou-platform"), BASE.allowedAudiences());
    }

    @Test
    void activeWindowUsesHalfOpenExpiry() {
        assertTrue(BASE.activeAt(START));
        assertTrue(BASE.activeAt(START.plusSeconds(3599)));
        assertFalse(BASE.activeAt(START.minusNanos(1)));
        assertFalse(BASE.activeAt(START.plusSeconds(3600)));
    }

    @Test
    void pendingOrSuspendedEnrollmentIsNeverActive() {
        assertFalse(copy(PlatformPrincipalEnrollmentStatus.PENDING).activeAt(START));
        assertFalse(copy(PlatformPrincipalEnrollmentStatus.SUSPENDED).activeAt(START));
        assertFalse(copy(PlatformPrincipalEnrollmentStatus.REVOKED).activeAt(START));
    }

    @Test
    void subjectIsNotSilentlyNormalized() {
        assertNotEquals(BASE.subject(), BASE.subject().toLowerCase());
    }

    @Test
    void invalidIssuerAndWindowAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> new PlatformPrincipalEnrollment(
                UUID.randomUUID(), PrincipalId.generate(), "not-an-absolute-uri", "subject",
                List.of("aud"), "strong", PlatformPrincipalEnrollmentStatus.PENDING,
                START, null, "evidence:1", 0));
        assertThrows(IllegalArgumentException.class, () -> new PlatformPrincipalEnrollment(
                UUID.randomUUID(), PrincipalId.generate(), "https://issuer.example", "subject",
                List.of("aud"), "strong", PlatformPrincipalEnrollmentStatus.PENDING,
                START, START, "evidence:1", 0));
    }

    private PlatformPrincipalEnrollment copy(PlatformPrincipalEnrollmentStatus status) {
        return new PlatformPrincipalEnrollment(BASE.enrollmentId(), BASE.principalId(), BASE.issuer(),
                BASE.subject(), BASE.allowedAudiences(), BASE.requiredAuthenticationStrength(),
                status, BASE.effectiveAt(), BASE.expiresAt(), BASE.evidenceRef(), BASE.version());
    }
}
