package tech.kayys.numou.security.spi.port;

import tech.kayys.numou.security.spi.authorization.ResourceTypeDefinition;

import java.util.Collection;

/**
 * Implemented by a capability to register the resource types it owns with Security.
 * Providers are trusted application wiring, never request-controlled input.
 */
public interface ResourceTypeDefinitionProvider {

    Collection<ResourceTypeDefinition> resourceTypes();
}
