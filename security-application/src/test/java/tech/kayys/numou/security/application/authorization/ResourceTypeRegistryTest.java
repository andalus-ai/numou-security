package tech.kayys.numou.security.application.authorization;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.spi.authorization.ResourceTypeDefinition;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ResourceTypeRegistryTest {

    @Test
    void registersCapabilityOwnedResourceTypes() {
        var definition = new ResourceTypeDefinition("accounting-ledger", "finance", true);
        var registry = new ResourceTypeRegistry(List.of(() -> List.of(definition)));

        assertEquals(definition, registry.find("accounting-ledger").orElseThrow());
        assertTrue(registry.find("unknown-resource").isEmpty());
    }

    @Test
    void rejectsDuplicateResourceTypeEvenWhenProvidersDisagree() {
        var finance = new ResourceTypeDefinition("accounting-ledger", "finance", true);
        var anotherOwner = new ResourceTypeDefinition("accounting-ledger", "other-capability", false);

        var error = assertThrows(IllegalStateException.class, () ->
                new ResourceTypeRegistry(List.of(
                        () -> List.of(finance),
                        () -> List.of(anotherOwner))));

        assertTrue(error.getMessage().contains("Duplicate resource type registration"));
        assertTrue(error.getMessage().contains("accounting-ledger"));
    }

    @Test
    void rejectsInvalidResourceTypeIdentifiers() {
        assertThrows(IllegalArgumentException.class,
                () -> new ResourceTypeDefinition("Accounting Ledger", "finance", true));
    }

    @Test
    void rejectsBlankOwnerCapability() {
        assertThrows(IllegalArgumentException.class,
                () -> new ResourceTypeDefinition("accounting-ledger", " ", true));
    }
}
