package tech.kayys.numou.security.application.authorization;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import tech.kayys.numou.security.spi.authorization.ResourceTypeDefinition;
import tech.kayys.numou.security.spi.port.ResourceTypeDefinitionProvider;
import tech.kayys.numou.security.spi.port.ResourceTypeRegistryPort;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Builds an immutable registry from trusted capability providers at application startup.
 * Duplicate declarations are rejected instead of allowing provider ordering to select policy.
 */
@ApplicationScoped
public class ResourceTypeRegistry implements ResourceTypeRegistryPort {

    private final Map<String, ResourceTypeDefinition> definitions;

    @Inject
    public ResourceTypeRegistry(Instance<ResourceTypeDefinitionProvider> providers) {
        this(collect(providers));
    }

    /** Constructor exposed for deterministic unit tests and non-CDI composition roots. */
    public ResourceTypeRegistry(Collection<ResourceTypeDefinitionProvider> providers) {
        Objects.requireNonNull(providers, "providers cannot be null");
        Map<String, ResourceTypeDefinition> registered = new LinkedHashMap<>();
        for (ResourceTypeDefinitionProvider provider : providers) {
            Objects.requireNonNull(provider, "provider cannot be null");
            Collection<ResourceTypeDefinition> declarations =
                    Objects.requireNonNull(provider.resourceTypes(), "provider resourceTypes cannot be null");
            for (ResourceTypeDefinition definition : declarations) {
                Objects.requireNonNull(definition, "resource type definition cannot be null");
                ResourceTypeDefinition previous = registered.putIfAbsent(definition.resourceType(), definition);
                if (previous != null) {
                    throw new IllegalStateException("Duplicate resource type registration: "
                            + definition.resourceType() + " (" + previous.ownerCapability()
                            + " and " + definition.ownerCapability() + ")");
                }
            }
        }
        this.definitions = Map.copyOf(registered);
    }

    private static Collection<ResourceTypeDefinitionProvider> collect(
            Instance<ResourceTypeDefinitionProvider> providers) {
        Objects.requireNonNull(providers, "providers cannot be null");
        return providers.stream().toList();
    }

    @Override
    public Optional<ResourceTypeDefinition> find(String resourceType) {
        if (resourceType == null || resourceType.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(definitions.get(resourceType));
    }
}
