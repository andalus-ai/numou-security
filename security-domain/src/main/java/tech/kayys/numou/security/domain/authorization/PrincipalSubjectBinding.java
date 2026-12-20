package tech.kayys.numou.security.domain.authorization;

import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/** Security-owned association to an Identity-owned canonical subject; grants no membership or permissions. */
public record PrincipalSubjectBinding(UUID id, TenantId tenantId, PrincipalId principalId,
        UUID subjectId, String subjectType, String verificationReference,
        Instant verifiedAt, Instant createdAt, Instant revokedAt, long version) {
    public static final String PERSON = "person";
    public static final String ORGANIZATION = "organization";

    public PrincipalSubjectBinding {
        Objects.requireNonNull(id, "id is required");
        Objects.requireNonNull(tenantId, "tenantId is required");
        Objects.requireNonNull(principalId, "principalId is required");
        Objects.requireNonNull(subjectId, "subjectId is required");
        if (!PERSON.equals(subjectType) && !ORGANIZATION.equals(subjectType))
            throw new IllegalArgumentException("Unsupported canonical subject type: " + subjectType);
        Objects.requireNonNull(verificationReference, "verificationReference is required");
        if (verificationReference.isBlank() || verificationReference.length() > 256)
            throw new IllegalArgumentException("verificationReference must contain 1..256 characters");
        Objects.requireNonNull(verifiedAt, "verifiedAt is required");
        Objects.requireNonNull(createdAt, "createdAt is required");
        if (verifiedAt.isAfter(createdAt)) throw new IllegalArgumentException("verifiedAt cannot be after createdAt");
        if (revokedAt != null && revokedAt.isBefore(createdAt))
            throw new IllegalArgumentException("revokedAt cannot precede createdAt");
        if (version < 0) throw new IllegalArgumentException("version cannot be negative");
    }

    public static PrincipalSubjectBinding verified(TenantId tenant, PrincipalId principal, UUID subject,
            String type, String verificationReference, Instant verifiedAt, Instant createdAt) {
        return new PrincipalSubjectBinding(UUID.randomUUID(), tenant, principal, subject, type,
                verificationReference, verifiedAt, createdAt, null, 0);
    }

    public boolean active() { return revokedAt == null; }

    public PrincipalSubjectBinding revoke(Instant at) {
        Objects.requireNonNull(at, "revocation time is required");
        if (!active()) return this;
        if (at.isBefore(createdAt)) throw new IllegalArgumentException("revocation cannot precede creation");
        return new PrincipalSubjectBinding(id, tenantId, principalId, subjectId, subjectType,
                verificationReference, verifiedAt, createdAt, at, version + 1);
    }
}
