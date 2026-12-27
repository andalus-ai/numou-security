package tech.kayys.numou.security.platform.principal.postgres.manifest;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.spi.port.PlatformEnrollmentManifestTrustPort;

import java.time.Clock;
import java.util.Objects;

/**
 * Offline bootstrap entry point. Only a deployment operator should invoke this
 * from a controlled import job; this is not an HTTP or tenant-facing API.
 */
public final class PlatformEnrollmentManifestImporter {
    private final PlatformEnrollmentManifestTrustPort trustPort;
    private final PlatformEnrollmentManifestVerifier verifier;
    private final PlatformEnrollmentManifestImportPort importPort;
    private final Clock clock;
    private final String expectedEnvironment;

    public PlatformEnrollmentManifestImporter(PlatformEnrollmentManifestTrustPort trustPort,
            PlatformEnrollmentManifestVerifier verifier, PlatformEnrollmentManifestImportPort importPort,
            Clock clock, String expectedEnvironment) {
        this.trustPort = Objects.requireNonNull(trustPort, "trustPort is required");
        this.verifier = Objects.requireNonNull(verifier, "verifier is required");
        this.importPort = Objects.requireNonNull(importPort, "importPort is required");
        this.clock = Objects.requireNonNull(clock, "clock is required");
        if (expectedEnvironment == null || expectedEnvironment.isBlank()) {
            throw new IllegalArgumentException("expectedEnvironment is required");
        }
        this.expectedEnvironment = expectedEnvironment;
    }

    public Uni<PlatformEnrollmentManifestImportPort.ImportResult> importSigned(
            SignedPlatformEnrollmentManifest signed) {
        Objects.requireNonNull(signed, "signed manifest is required");
        var manifest = signed.manifest();
        return trustPort.findTrustedEd25519Key(manifest.keyId(), clock.instant())
                .onItem().ifNull().failWith(() -> new SecurityException("manifest signer is not trusted"))
                .onItem().transformToUni(optional -> {
                    var key = optional.orElseThrow(() -> new SecurityException("manifest signer is not trusted"));
                    var verified = verifier.verify(signed, key, expectedEnvironment);
                    return importPort.importAtomically(manifest, verified.sha256(), verified.verifiedAt());
                });
    }
}
