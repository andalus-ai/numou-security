package tech.kayys.numou.security.platform.principal.postgres.manifest;

import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.spi.port.PlatformEnrollmentManifestTrustPort;

import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class PlatformEnrollmentManifestImporterTest {
    private static final Instant NOW = Instant.parse("2026-12-28T10:00:00Z");

    @Test
    void trustedManifestIsVerifiedBeforeAtomicImport() throws Exception {
        var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var manifest = manifest("production");
        var signed = sign(manifest, pair.getPrivate());
        var importCalls = new AtomicInteger();
        PlatformEnrollmentManifestTrustPort trust = (keyId, at) ->
                Uni.createFrom().item(Optional.of(pair.getPublic()));
        PlatformEnrollmentManifestImportPort persistence = (m, digest, at) -> {
            importCalls.incrementAndGet();
            assertEquals(manifest, m);
            assertEquals(64, digest.length());
            return Uni.createFrom().item(PlatformEnrollmentManifestImportPort.ImportResult.IMPORTED);
        };
        var importer = new PlatformEnrollmentManifestImporter(trust,
                new PlatformEnrollmentManifestVerifier(Clock.fixed(NOW, ZoneOffset.UTC), Duration.ZERO),
                persistence, Clock.fixed(NOW, ZoneOffset.UTC), "production");

        assertEquals(PlatformEnrollmentManifestImportPort.ImportResult.IMPORTED,
                importer.importSigned(signed).await().indefinitely());
        assertEquals(1, importCalls.get());
    }

    @Test
    void unknownSignerAndInvalidSignatureNeverReachPersistence() throws Exception {
        var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var manifest = manifest("production");
        var signed = sign(manifest, pair.getPrivate());
        var importCalls = new AtomicInteger();
        PlatformEnrollmentManifestTrustPort unknown = (keyId, at) -> Uni.createFrom().item(Optional.empty());
        PlatformEnrollmentManifestImportPort persistence = (m, digest, at) -> {
            importCalls.incrementAndGet();
            return Uni.createFrom().item(PlatformEnrollmentManifestImportPort.ImportResult.IMPORTED);
        };
        var verifier = new PlatformEnrollmentManifestVerifier(
                Clock.fixed(NOW, ZoneOffset.UTC), Duration.ZERO);
        var unknownImporter = new PlatformEnrollmentManifestImporter(unknown, verifier, persistence,
                Clock.fixed(NOW, ZoneOffset.UTC), "production");
        assertThrows(RuntimeException.class, () -> unknownImporter.importSigned(signed).await().indefinitely());

        var wrongKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        PlatformEnrollmentManifestTrustPort wrongTrust = (keyId, at) ->
                Uni.createFrom().item(Optional.of(wrongKey.getPublic()));
        var invalidImporter = new PlatformEnrollmentManifestImporter(wrongTrust, verifier, persistence,
                Clock.fixed(NOW, ZoneOffset.UTC), "production");
        assertThrows(RuntimeException.class, () -> invalidImporter.importSigned(signed).await().indefinitely());
        assertEquals(0, importCalls.get());
    }

    private static PlatformEnrollmentManifest manifest(String environment) {
        var entry = new PlatformEnrollmentManifest.EnrollmentEntry(
                UUID.fromString("00000000-0000-0000-0000-000000000101"),
                UUID.fromString("00000000-0000-0000-0000-000000000201"),
                "https://issuer.example", "subject-1", List.of("numou-platform"),
                "phishing-resistant", NOW.plusSeconds(60), null, "evidence:enrollment-1");
        return new PlatformEnrollmentManifest(1, "bootstrap-key-1", environment, "nonce-importer",
                NOW.minusSeconds(10), NOW.plusSeconds(300), "evidence:manifest-importer", List.of(entry));
    }

    private static SignedPlatformEnrollmentManifest sign(PlatformEnrollmentManifest manifest,
                                                            java.security.PrivateKey privateKey) throws Exception {
        Signature signature = Signature.getInstance("Ed25519");
        signature.initSign(privateKey);
        signature.update(PlatformEnrollmentManifestVerifier.canonicalBytes(manifest));
        return new SignedPlatformEnrollmentManifest(manifest, signature.sign());
    }
}
