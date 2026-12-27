package tech.kayys.numou.security.domain.authorization;

/** Lifecycle state of a Security-owned non-human principal registration. */
public enum ServiceRegistrationStatus {
    ACTIVE,
    SUSPENDED,
    REVOKED
}
