package tech.kayys.numou.security.platform.principal.postgres.manifest;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Objects;

/** Deterministic Ed25519 verification for offline, environment-bound manifests. */
public final class PlatformEnrollmentManifestVerifier {
    private static final String DOMAIN = "NUMOU-PLATFORM-ENROLLMENT-MANIFEST-V1";
    private static final Duration MAXIMUM_MANIFEST_VALIDITY = Duration.ofDays(7);
    private final Clock clock;
    private final Duration allowedClockSkew;

    public PlatformEnrollmentManifestVerifier(Clock clock, Duration allowedClockSkew) {
        this.clock = Objects.requireNonNull(clock, "clock is required");
        this.allowedClockSkew = Objects.requireNonNull(allowedClockSkew, "allowedClockSkew is required");
        if (allowedClockSkew.isNegative() || allowedClockSkew.compareTo(Duration.ofMinutes(5)) > 0) {
            throw new IllegalArgumentException("clock skew must be between zero and five minutes");
        }
    }

    public Verification verify(SignedPlatformEnrollmentManifest signed, PublicKey trustedKey,
                               String expectedEnvironment) {
        Objects.requireNonNull(signed, "signed manifest is required");
        Objects.requireNonNull(trustedKey, "trusted key is required");
        if (!"EdDSA".equalsIgnoreCase(trustedKey.getAlgorithm())
                && !"Ed25519".equalsIgnoreCase(trustedKey.getAlgorithm())) {
            throw new IllegalArgumentException("trusted manifest key must be Ed25519");
        }
        PlatformEnrollmentManifest manifest = signed.manifest();
        if (!manifest.targetEnvironment().equals(expectedEnvironment)) {
            throw new SecurityException("manifest target environment mismatch");
        }
        Instant now = clock.instant();
        if (manifest.issuedAt().isAfter(now.plus(allowedClockSkew))) {
            throw new SecurityException("manifest issuedAt is in the future");
        }
        if (Duration.between(manifest.issuedAt(), manifest.expiresAt()).compareTo(MAXIMUM_MANIFEST_VALIDITY) > 0) {
            throw new SecurityException("manifest validity exceeds seven days");
        }
        if (!manifest.expiresAt().isAfter(now)) {
            throw new SecurityException("manifest has expired");
        }
        if (!manifest.expiresAt().isAfter(manifest.issuedAt())) {
            throw new SecurityException("manifest validity window is invalid");
        }
        byte[] canonical = canonicalBytes(manifest);
        try {
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(trustedKey);
            verifier.update(canonical);
            if (!verifier.verify(signed.signature())) {
                throw new SecurityException("manifest signature is invalid");
            }
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(canonical);
            return new Verification(HexFormat.of().formatHex(digest), now, canonical.length);
        } catch (SecurityException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new IllegalStateException("Unable to verify platform enrollment manifest", exception);
        }
    }

    static byte[] canonicalBytes(PlatformEnrollmentManifest manifest) {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (DataOutputStream out = new DataOutputStream(bytes)) {
                write(out, DOMAIN);
                out.writeInt(manifest.schemaVersion());
                write(out, manifest.keyId());
                write(out, manifest.targetEnvironment());
                write(out, manifest.nonce());
                writeInstant(out, manifest.issuedAt());
                writeInstant(out, manifest.expiresAt());
                write(out, manifest.evidenceRef());
                out.writeInt(manifest.enrollments().size());
                for (PlatformEnrollmentManifest.EnrollmentEntry entry : manifest.enrollments()) {
                    write(out, entry.enrollmentId().toString());
                    write(out, entry.principalId().toString());
                    write(out, entry.issuer());
                    write(out, entry.subject());
                    out.writeInt(entry.allowedAudiences().size());
                    for (String audience : entry.allowedAudiences()) write(out, audience);
                    write(out, entry.requiredAuthenticationStrength());
                    writeInstant(out, entry.effectiveAt());
                    out.writeBoolean(entry.expiresAt() != null);
                    if (entry.expiresAt() != null) writeInstant(out, entry.expiresAt());
                    write(out, entry.evidenceRef());
                }
            }
            return bytes.toByteArray();
        } catch (IOException impossible) {
            throw new IllegalStateException("Unable to encode manifest", impossible);
        }
    }

    private static void writeInstant(DataOutputStream out, Instant value) throws IOException {
        out.writeLong(value.getEpochSecond());
        out.writeInt(value.getNano());
    }

    private static void write(DataOutputStream out, String value) throws IOException {
        byte[] encoded = value.getBytes(StandardCharsets.UTF_8);
        out.writeInt(encoded.length);
        out.write(encoded);
    }

    public record Verification(String sha256, Instant verifiedAt, int canonicalPayloadBytes) { }
}
