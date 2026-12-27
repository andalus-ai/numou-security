package tech.kayys.numou.security.platform.principal.postgres.manifest;

import org.junit.jupiter.api.Test;

import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class PlatformEnrollmentManifestVerifierTest {
    private static final Instant NOW = Instant.parse("2026-12-28T10:00:00.123456789Z");

    @Test
    void verifiesDetachedEd25519SignatureAndEnvironment() throws Exception {
        var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var manifest = manifest("production", "nonce-1");
        var signed = sign(manifest, pair.getPrivate());
        var verifier = new PlatformEnrollmentManifestVerifier(
                Clock.fixed(NOW, ZoneOffset.UTC), Duration.ofSeconds(30));

        var result = verifier.verify(signed, pair.getPublic(), "production");
        assertEquals(64, result.sha256().length());
        assertEquals(NOW, result.verifiedAt());
        assertThrows(SecurityException.class, () -> verifier.verify(signed, pair.getPublic(), "staging"));
    }

    @Test
    void rejectsTamperedPayloadAndExpiredManifest() throws Exception {
        var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var original = manifest("production", "nonce-2");
        var signed = sign(original, pair.getPrivate());
        var tampered = new SignedPlatformEnrollmentManifest(manifest("production", "nonce-3"), signed.signature());
        var verifier = new PlatformEnrollmentManifestVerifier(
                Clock.fixed(NOW, ZoneOffset.UTC), Duration.ZERO);

        assertThrows(SecurityException.class, () -> verifier.verify(tampered, pair.getPublic(), "production"));
        var expired = new PlatformEnrollmentManifest(1, "bootstrap-key-1", "production", "nonce-4",
                NOW.minusSeconds(600), NOW.minusSeconds(1), "evidence:manifest-4", original.enrollments());
        var expiredSigned = sign(expired, pair.getPrivate());
        assertThrows(SecurityException.class, () -> verifier.verify(expiredSigned, pair.getPublic(), "production"));
    }

    @Test
    void rejectsManifestValidityLongerThanSevenDays() throws Exception {
        var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var base = manifest("production", "nonce-long-lived");
        var longLived = new PlatformEnrollmentManifest(1, base.keyId(), base.targetEnvironment(), base.nonce(),
                NOW.minusSeconds(10), NOW.plus(Duration.ofDays(8)), base.evidenceRef(), base.enrollments());
        var signed = sign(longLived, pair.getPrivate());
        var verifier = new PlatformEnrollmentManifestVerifier(Clock.fixed(NOW, ZoneOffset.UTC), Duration.ZERO);
        assertThrows(SecurityException.class, () -> verifier.verify(signed, pair.getPublic(), "production"));
    }

    @Test
    void canonicalSignatureIncludesNanosecondPrecision() throws Exception {
        var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var first = manifest("production", "nonce-5");
        var secondEntry = new PlatformEnrollmentManifest.EnrollmentEntry(
                first.enrollments().get(0).enrollmentId(), first.enrollments().get(0).principalId(),
                first.enrollments().get(0).issuer(), first.enrollments().get(0).subject(),
                first.enrollments().get(0).allowedAudiences(),
                first.enrollments().get(0).requiredAuthenticationStrength(),
                first.enrollments().get(0).effectiveAt().plusNanos(1),
                first.enrollments().get(0).expiresAt(), first.enrollments().get(0).evidenceRef());
        var second = new PlatformEnrollmentManifest(1, first.keyId(), first.targetEnvironment(), first.nonce(),
                first.issuedAt(), first.expiresAt(), first.evidenceRef(), List.of(secondEntry));
        var signed = sign(first, pair.getPrivate());
        var verifier = new PlatformEnrollmentManifestVerifier(Clock.fixed(NOW, ZoneOffset.UTC), Duration.ZERO);
        assertThrows(SecurityException.class, () -> verifier.verify(
                new SignedPlatformEnrollmentManifest(second, signed.signature()), pair.getPublic(), "production"));
    }

    private static PlatformEnrollmentManifest manifest(String environment, String nonce) {
        var entry = new PlatformEnrollmentManifest.EnrollmentEntry(
                UUID.fromString("00000000-0000-0000-0000-000000000101"),
                UUID.fromString("00000000-0000-0000-0000-000000000201"),
                "https://issuer.example", "subject-1", List.of("numou-platform"),
                "phishing-resistant", NOW.plusSeconds(60), NOW.plusSeconds(3600), "evidence:enrollment-1");
        return new PlatformEnrollmentManifest(1, "bootstrap-key-1", environment, nonce,
                NOW.minusSeconds(10), NOW.plusSeconds(300), "evidence:manifest-1", List.of(entry));
    }

    private static SignedPlatformEnrollmentManifest sign(PlatformEnrollmentManifest manifest,
                                                            java.security.PrivateKey privateKey) throws Exception {
        Signature signature = Signature.getInstance("Ed25519");
        signature.initSign(privateKey);
        signature.update(PlatformEnrollmentManifestVerifier.canonicalBytes(manifest));
        return new SignedPlatformEnrollmentManifest(manifest, signature.sign());
    }
}
