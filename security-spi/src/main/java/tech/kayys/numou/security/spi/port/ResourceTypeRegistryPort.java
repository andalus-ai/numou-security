package tech.kayys.numou.security.spi.port;

import tech.kayys.numou.security.spi.authorization.ResourceTypeDefinition;

import java.util.Optional;

/** Read-only registry of capability-owned resource authorization requirements. */
public interface ResourceTypeRegistryPort {

    /** Returns the registered definition, or empty when the type has no capability registration. */
    Optional<ResourceTypeDefinition> find(String resourceType);
}
