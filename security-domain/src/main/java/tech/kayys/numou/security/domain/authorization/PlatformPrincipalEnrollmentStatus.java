package tech.kayys.numou.security.domain.authorization;

/** Lifecycle state of a globally enrolled platform authentication identity. */
public enum PlatformPrincipalEnrollmentStatus {
    PENDING,
    ACTIVE,
    SUSPENDED,
    REVOKED
}
