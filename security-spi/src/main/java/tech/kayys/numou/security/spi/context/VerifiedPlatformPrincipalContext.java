package tech.kayys.numou.security.spi.context;

import tech.kayys.numou.security.domain.authorization.Principal;

import java.time.Instant;
import java.util.Objects;

/** Immutable provenance established by a trusted platform authentication boundary. */
public record VerifiedPlatformPrincipalContext(
        Principal principal, String issuer, Instant authenticatedAt, String authenticationEvidenceRef) {
    public VerifiedPlatformPrincipalContext {
        Objects.requireNonNull(principal, "principal cannot be null");
        if (!principal.isPlatformPrincipal()) {
            throw new IllegalArgumentException("A verified platform context requires a PLATFORM principal");
        }
        issuer = requireText(issuer, "issuer");
        Objects.requireNonNull(authenticatedAt, "authenticatedAt cannot be null");
        authenticationEvidenceRef = requireText(authenticationEvidenceRef, "authenticationEvidenceRef");
    }
    private static String requireText(String value, String name) {
        if (value == null || value.isBlank()) throw new IllegalArgumentException(name + " cannot be blank");
        return value;
    }
}
