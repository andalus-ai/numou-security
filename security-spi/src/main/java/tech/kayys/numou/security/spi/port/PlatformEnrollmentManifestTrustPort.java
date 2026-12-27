package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;

import java.security.PublicKey;
import java.time.Instant;
import java.util.Optional;

/** Resolves pinned, deployment-managed signing keys; it must never trust keys from a manifest. */
public interface PlatformEnrollmentManifestTrustPort {
    Uni<Optional<PublicKey>> findTrustedEd25519Key(String keyId, Instant at);
}
