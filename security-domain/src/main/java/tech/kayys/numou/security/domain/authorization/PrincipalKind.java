package tech.kayys.numou.security.domain.authorization;

/**
 * The kind of authenticated actor. This is identity provenance, not an
 * authorization grant or a tenant membership.
 */
public enum PrincipalKind {
    /** Human user authenticated through the interactive/user identity path. */
    HUMAN,
    /** Non-human workload authenticated through the trusted service-identity path. */
    SERVICE,
    /** Explicit platform actor established by a separately trusted boundary. */
    PLATFORM
}
