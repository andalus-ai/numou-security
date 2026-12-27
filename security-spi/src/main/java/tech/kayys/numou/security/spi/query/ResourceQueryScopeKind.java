package tech.kayys.numou.security.spi.query;

/**
 * Strength of the capability-owned restriction attached to an authorized query.
 */
public enum ResourceQueryScopeKind {
    /** Query is constrained to the verified tenant; resource type is explicitly registered as tenant-wide. */
    TENANT,
    /** Query is additionally constrained by resource-owner rules such as ownership, assignment or visibility. */
    RESTRICTED
}
