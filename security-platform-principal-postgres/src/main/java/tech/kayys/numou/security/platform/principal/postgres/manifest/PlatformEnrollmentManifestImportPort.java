package tech.kayys.numou.security.platform.principal.postgres.manifest;

import io.smallrye.mutiny.Uni;

import java.time.Instant;

/** Atomic persistence boundary for verified bootstrap manifests. */
public interface PlatformEnrollmentManifestImportPort {
    Uni<ImportResult> importAtomically(PlatformEnrollmentManifest manifest, String sha256,
                                       Instant importedAt);

    enum ImportResult { IMPORTED, IDENTICAL_REPLAY }
}
