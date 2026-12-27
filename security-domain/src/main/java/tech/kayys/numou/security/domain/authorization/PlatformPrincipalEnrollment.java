package tech.kayys.numou.security.domain.authorization;

import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Security-owned binding between one exact external issuer/subject pair and a
 * persisted platform PrincipalId. Enrollment establishes identity eligibility,
 * never authorization.
 */
public record PlatformPrincipalEnrollment(
        UUID enrollmentId,
        PrincipalId principalId,
        String issuer,
        String subject,
        List<String> allowedAudiences,
        String requiredAuthenticationStrength,
        PlatformPrincipalEnrollmentStatus status,
        Instant effectiveAt,
        Instant expiresAt,
        String evidenceRef,
        long version) {

    public PlatformPrincipalEnrollment {
        Objects.requireNonNull(enrollmentId, "enrollmentId is required");
        Objects.requireNonNull(principalId, "principalId is required");
        issuer = required(issuer, "issuer");
        URI issuerUri = URI.create(issuer);
        if (!issuerUri.isAbsolute()) {
            throw new IllegalArgumentException("issuer must be an absolute URI");
        }
        // Issuer and subject are deliberately preserved exactly. OIDC subjects
        // are case-sensitive; issuer-specific canonicalization belongs upstream.
        subject = required(subject, "subject");
        allowedAudiences = List.copyOf(Objects.requireNonNull(allowedAudiences, "allowedAudiences is required"));
        if (allowedAudiences.isEmpty() || allowedAudiences.stream().anyMatch(a -> a == null || a.isBlank())) {
            throw new IllegalArgumentException("at least one non-blank audience is required");
        }
        requiredAuthenticationStrength = required(requiredAuthenticationStrength, "requiredAuthenticationStrength");
        Objects.requireNonNull(status, "status is required");
        Objects.requireNonNull(effectiveAt, "effectiveAt is required");
        if (expiresAt != null && !expiresAt.isAfter(effectiveAt)) {
            throw new IllegalArgumentException("expiresAt must be after effectiveAt");
        }
        evidenceRef = required(evidenceRef, "evidenceRef");
        if (version < 0) throw new IllegalArgumentException("version cannot be negative");
    }

    public boolean activeAt(Instant at) {
        Objects.requireNonNull(at, "at is required");
        return status == PlatformPrincipalEnrollmentStatus.ACTIVE
                && !at.isBefore(effectiveAt)
                && (expiresAt == null || at.isBefore(expiresAt));
    }

    private static String required(String value, String name) {
        Objects.requireNonNull(value, name + " is required");
        if (value.isBlank()) throw new IllegalArgumentException(name + " cannot be blank");
        return value;
    }
}
