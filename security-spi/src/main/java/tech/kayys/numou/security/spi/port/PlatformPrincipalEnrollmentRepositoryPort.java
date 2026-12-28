package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authorization.PlatformPrincipalEnrollment;

import java.util.Optional;

/**
 * Read-only global enrollment lookup used only after cryptographic token
 * validation. Exact issuer and subject values are matched without rewriting.
 */
public interface PlatformPrincipalEnrollmentRepositoryPort {
    Uni<Optional<PlatformPrincipalEnrollment>> findByIssuerAndSubject(String issuer, String subject);
}
