package tech.kayys.numou.security.spi.port;

import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;

import java.util.Optional;

/**
 * Read-only access to the authenticated principal and verified tenant scope for the current execution.
 *
 * <p>Implementations must derive values from Security's validated request context. They must never
 * reconstruct identity from headers, raw JWT claims, actor display names, or caller-provided values.
 * Background jobs and unauthenticated requests may have no current context.
 */
public interface CurrentPrincipalContextPort {

    /** Returns the current verified context, or empty when no authenticated request context exists. */
    Optional<VerifiedPrincipalContext> current();

    /**
     * Returns the current verified context or fails closed when none exists.
     *
     * @throws IllegalStateException when the current execution is not authenticated and tenant-resolved
     */
    default VerifiedPrincipalContext require() {
        return current().orElseThrow(() ->
                new IllegalStateException("No verified principal context is available"));
    }
}
