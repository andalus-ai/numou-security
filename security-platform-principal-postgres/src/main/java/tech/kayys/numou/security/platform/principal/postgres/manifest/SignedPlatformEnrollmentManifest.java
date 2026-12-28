package tech.kayys.numou.security.platform.principal.postgres.manifest;

import java.util.Objects;

/** Manifest payload plus detached Ed25519 signature bytes. */
public record SignedPlatformEnrollmentManifest(PlatformEnrollmentManifest manifest, byte[] signature) {
    public SignedPlatformEnrollmentManifest {
        Objects.requireNonNull(manifest, "manifest is required");
        signature = Objects.requireNonNull(signature, "signature is required").clone();
        if (signature.length != 64) throw new IllegalArgumentException("Ed25519 signature must be 64 bytes");
    }

    @Override
    public byte[] signature() {
        return signature.clone();
    }
}
