package tech.kayys.numou.security.domain.policy;

/** Lifecycle state of an immutable policy revision. */
public enum PolicyStatus {
    DRAFT,
    PUBLISHED,
    REVOKED
}
