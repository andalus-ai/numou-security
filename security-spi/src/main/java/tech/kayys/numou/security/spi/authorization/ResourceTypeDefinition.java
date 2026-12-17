package tech.kayys.numou.security.spi.authorization;

import java.util.Objects;

/**
 * Capability-owned declaration of the authorization semantics for a resource type.
 *
 * @param resourceType stable, lower-case resource type identifier used in AccessRequest
 * @param ownerCapability capability that owns the resource and its lifecycle
 * @param instanceScopeRequired whether collection access must be constrained by resource-level policy
 */
public record ResourceTypeDefinition(
        String resourceType,
        String ownerCapability,
        boolean instanceScopeRequired) {

    public ResourceTypeDefinition {
        Objects.requireNonNull(resourceType, "resourceType cannot be null");
        Objects.requireNonNull(ownerCapability, "ownerCapability cannot be null");
        if (!resourceType.matches("[a-z][a-z0-9-]*")) {
            throw new IllegalArgumentException("resourceType must be a stable lower-case identifier");
        }
        if (ownerCapability.isBlank()) {
            throw new IllegalArgumentException("ownerCapability cannot be blank");
        }
    }
}
