package tech.kayys.numou.security.adapter;

import org.junit.jupiter.api.Test;

import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ConfiguredPlatformEnrollmentManifestTrustStoreTest {

    private static final Instant NOW = Instant.parse("2026-12-30T00:00:00Z");

    @Test
    void resolvesOnlyExactEnvironmentAndActiveKeyWindow() throws Exception {
        var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var store = new ConfiguredPlatformEnrollmentManifestTrustStore(
                "production",
                List.of(entry("prod-2026", "production", NOW.minusSeconds(60),
                        NOW.plusSeconds(60), pair.getPublic().getEncoded())),
                Clock.fixed(NOW, ZoneOffset.UTC));

        assertTrue(store.findTrustedEd25519Key("prod-2026", NOW).await().indefinitely().isPresent());
        assertTrue(store.findTrustedEd25519Key("prod-2026", NOW.plusSeconds(60))
                .await().indefinitely().isEmpty());
        assertTrue(store.findTrustedEd25519Key("missing", NOW).await().indefinitely().isEmpty());
    }

    @Test
    void rejectsWrongEnvironmentAndExpiredAtRuntime() throws Exception {
        var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var store = new ConfiguredPlatformEnrollmentManifestTrustStore(
                "staging",
                List.of(entry("prod-2026", "production", NOW.minusSeconds(60),
                        NOW.plusSeconds(60), pair.getPublic().getEncoded())),
                Clock.fixed(NOW, ZoneOffset.UTC));

        assertTrue(store.findTrustedEd25519Key("prod-2026", NOW).await().indefinitely().isEmpty());
    }

    @Test
    void failsClosedOnMissingEnvironmentDuplicateIdsOrMalformedKeys() {
        assertThrows(IllegalStateException.class,
                () -> new ConfiguredPlatformEnrollmentManifestTrustStore(
                        "UNCONFIGURED", List.of(), Clock.fixed(NOW, ZoneOffset.UTC)));
        assertThrows(IllegalStateException.class,
                () -> new ConfiguredPlatformEnrollmentManifestTrustStore(
                        "production", List.of("broken"), Clock.fixed(NOW, ZoneOffset.UTC)));
        try {
            var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            String configured = entry("duplicate", "production", NOW.minusSeconds(60),
                    NOW.plusSeconds(60), pair.getPublic().getEncoded());
            assertThrows(IllegalStateException.class,
                    () -> new ConfiguredPlatformEnrollmentManifestTrustStore(
                            "production", List.of(configured, configured), Clock.fixed(NOW, ZoneOffset.UTC)));
        } catch (Exception failure) {
            fail(failure);
        }
    }

    private static String entry(String id, String environment, Instant from, Instant until, byte[] key) {
        return id + "|" + environment + "|" + from.getEpochSecond() + "|" + until.getEpochSecond()
                + "|" + Base64.getEncoder().encodeToString(key);
    }
}
