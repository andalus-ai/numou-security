package tech.kayys.numou.security.spi.port;

/**
 * Declares whether a resource type requires resource/ownership authorization
 * in addition to RBAC.
 *
 * <p>Implementations must be backed by trusted server-side policy, never by
 * request attributes. They must return {@code true} for unknown resource types
 * and for ownership-sensitive resources (for example company, ledger and
 * fiscal-period resources). Returning {@code false} is an explicit declaration
 * that the resource type is safe for RBAC-only authorization.
 */
@FunctionalInterface
public interface ResourceAuthorizationRequirementPort {

    /**
     * @param resourceType canonical resource type from the authorization request
     * @return true when a resource authorization evaluator is mandatory
     */
    boolean isRequired(String resourceType);
}
