package tech.kayys.numou.security.adapter;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import tech.kayys.numou.security.spi.port.PlatformEnrollmentManifestTrustPort;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Resolves Ed25519 manifest verification keys from deployment-owned configuration.
 *
 * <p>Each configured key is scoped to one exact deployment environment and a
 * half-open validity interval. The manifest supplies only a key ID; it cannot
 * supply or override key material, environment scope, or validity.
 */
@ApplicationScoped
public class ConfiguredPlatformEnrollmentManifestTrustStore
        implements PlatformEnrollmentManifestTrustPort {

    private final String environment;
    private final Map<String, TrustedKey> keys;
    private final Clock clock;

    @Inject
    public ConfiguredPlatformEnrollmentManifestTrustStore(
            @ConfigProperty(name = "numou.security.platform-enrollment.environment", defaultValue = "UNCONFIGURED")
            String environment,
            @ConfigProperty(name = "numou.security.platform-enrollment.trust.keys", defaultValue = "")
            List<String> configuredKeys) {
        this(environment, configuredKeys, Clock.systemUTC());
    }

    ConfiguredPlatformEnrollmentManifestTrustStore(
            String environment, List<String> configuredKeys, Clock clock) {
        if (environment == null || environment.isBlank() || "UNCONFIGURED".equals(environment)) {
            throw new IllegalStateException("Platform enrollment trust environment is not configured");
        }
        this.environment = environment;
        this.clock = clock;
        Map<String, TrustedKey> parsed = new HashMap<>();
        if (configuredKeys != null) {
            for (String configured : configuredKeys) {
                if (configured == null || configured.isBlank()) {
                    continue;
                }
                TrustedKey key = parse(configured);
                if (parsed.putIfAbsent(key.keyId(), key) != null) {
                    throw new IllegalStateException("Duplicate platform enrollment trust key ID: " + key.keyId());
                }
            }
        }
        this.keys = Map.copyOf(parsed);
    }

    @Override
    public Uni<Optional<PublicKey>> findTrustedEd25519Key(String keyId, Instant at) {
        if (keyId == null || keyId.isBlank() || at == null) {
            return Uni.createFrom().item(Optional.empty());
        }
        TrustedKey trusted = keys.get(keyId);
        if (trusted == null
                || !environment.equals(trusted.environment())
                || at.isBefore(trusted.validFrom())
                || !at.isBefore(trusted.validUntil())
                || clock.instant().isBefore(trusted.validFrom())
                || !clock.instant().isBefore(trusted.validUntil())) {
            return Uni.createFrom().item(Optional.empty());
        }
        return Uni.createFrom().item(Optional.of(trusted.publicKey()));
    }

    private static TrustedKey parse(String value) {
        String[] fields = value.split("\\|", -1);
        if (fields.length != 5) {
            throw new IllegalStateException("Invalid platform enrollment trust key entry; expected five pipe-delimited fields");
        }
        try {
            String keyId = fields[0];
            String environment = fields[1];
            if (keyId.isBlank() || keyId.length() > 128 || environment.isBlank()) {
                throw new IllegalArgumentException("Missing key ID or environment");
            }
            Instant validFrom = Instant.ofEpochSecond(Long.parseLong(fields[2]));
            Instant validUntil = Instant.ofEpochSecond(Long.parseLong(fields[3]));
            if (!validFrom.isBefore(validUntil)) {
                throw new IllegalArgumentException("Invalid key validity interval");
            }
            byte[] encoded = Base64.getDecoder().decode(fields[4]);
            PublicKey publicKey = KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(encoded));
            if (!"EdDSA".equalsIgnoreCase(publicKey.getAlgorithm())
                    && !"Ed25519".equalsIgnoreCase(publicKey.getAlgorithm())) {
                throw new IllegalArgumentException("Only Ed25519 public keys are accepted");
            }
            return new TrustedKey(keyId, environment, validFrom, validUntil, publicKey);
        } catch (Exception invalid) {
            throw new IllegalStateException("Invalid platform enrollment trust key configuration", invalid);
        }
    }

    private record TrustedKey(
            String keyId, String environment, Instant validFrom, Instant validUntil, PublicKey publicKey) {
    }
}
