package tech.kayys.numou.security.platform.principal.postgres.manifest;

import java.time.Instant;
import java.net.URI;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Typed payload for an offline enrollment manifest. The detached Ed25519
 * signature covers the deterministic canonical encoding, not caller JSON.
 */
public record PlatformEnrollmentManifest(
        int schemaVersion,
        String keyId,
        String targetEnvironment,
        String nonce,
        Instant issuedAt,
        Instant expiresAt,
        String evidenceRef,
        List<EnrollmentEntry> enrollments) {

    public PlatformEnrollmentManifest {
        if (schemaVersion != 1) throw new IllegalArgumentException("unsupported manifest schema version");
        keyId = bounded(keyId, "keyId", 256);
        targetEnvironment = bounded(targetEnvironment, "targetEnvironment", 128);
        nonce = bounded(nonce, "nonce", 256);
        issuedAt = Objects.requireNonNull(issuedAt, "issuedAt is required");
        expiresAt = Objects.requireNonNull(expiresAt, "expiresAt is required");
        if (!expiresAt.isAfter(issuedAt)) throw new IllegalArgumentException("expiresAt must be after issuedAt");
        evidenceRef = bounded(evidenceRef, "evidenceRef", 512);
        enrollments = List.copyOf(Objects.requireNonNull(enrollments, "enrollments is required"));
        if (enrollments.isEmpty()) throw new IllegalArgumentException("manifest must contain at least one enrollment");
        if (enrollments.size() > 500) throw new IllegalArgumentException("manifest exceeds 500 enrollments");
        List<EnrollmentEntry> sorted = new ArrayList<>(enrollments);
        sorted.sort(Comparator.comparing(e -> e.enrollmentId().toString()));
        if (!sorted.equals(enrollments)) throw new IllegalArgumentException("enrollments must be sorted by enrollmentId");
        Set<UUID> ids = new HashSet<>();
        Set<UUID> principals = new HashSet<>();
        Set<String> issuerSubjects = new HashSet<>();
        for (EnrollmentEntry entry : enrollments) {
            if (!ids.add(entry.enrollmentId())) throw new IllegalArgumentException("duplicate enrollmentId");
            if (!principals.add(entry.principalId())) throw new IllegalArgumentException("duplicate principalId");
            if (!issuerSubjects.add(entry.issuer() + "\u0000" + entry.subject())) {
                throw new IllegalArgumentException("duplicate issuer/subject binding");
            }
        }
    }

    public record EnrollmentEntry(
            UUID enrollmentId,
            UUID principalId,
            String issuer,
            String subject,
            List<String> allowedAudiences,
            String requiredAuthenticationStrength,
            Instant effectiveAt,
            Instant expiresAt,
            String evidenceRef) {
        public EnrollmentEntry {
            Objects.requireNonNull(enrollmentId, "enrollmentId is required");
            Objects.requireNonNull(principalId, "principalId is required");
            issuer = bounded(issuer, "issuer", 512);
            if (!URI.create(issuer).isAbsolute()) throw new IllegalArgumentException("issuer must be an absolute URI");
            subject = bounded(subject, "subject", 512);
            allowedAudiences = List.copyOf(Objects.requireNonNull(allowedAudiences, "allowedAudiences is required"));
            if (allowedAudiences.isEmpty() || allowedAudiences.size() > 32) {
                throw new IllegalArgumentException("each enrollment requires 1..32 audiences");
            }
            List<String> sorted = allowedAudiences.stream().sorted().toList();
            if (!sorted.equals(allowedAudiences) || new HashSet<>(allowedAudiences).size() != allowedAudiences.size()
                    || allowedAudiences.stream().anyMatch(a -> a.isBlank() || a.length() > 512)) {
                throw new IllegalArgumentException("audiences must be unique, non-blank and sorted");
            }
            requiredAuthenticationStrength = bounded(requiredAuthenticationStrength, "requiredAuthenticationStrength", 128);
            effectiveAt = Objects.requireNonNull(effectiveAt, "effectiveAt is required");
            if (expiresAt != null && !expiresAt.isAfter(effectiveAt)) {
                throw new IllegalArgumentException("enrollment expiresAt must be after effectiveAt");
            }
            evidenceRef = bounded(evidenceRef, "evidenceRef", 512);
        }
    }

    private static String bounded(String value, String field, int maxLength) {
        Objects.requireNonNull(value, field + " is required");
        if (value.isBlank() || value.length() > maxLength) {
            throw new IllegalArgumentException(field + " is blank or exceeds " + maxLength + " characters");
        }
        return value;
    }
}
