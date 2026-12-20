package tech.kayys.numou.security.domain.capability;

import java.util.Objects;
import java.util.UUID;

/** Internal opaque reference to a capability credential; never a bearer secret. */
public record CapabilityCredentialReference(UUID value) {
    public CapabilityCredentialReference {
        Objects.requireNonNull(value, "value is required");
    }

    public static CapabilityCredentialReference generate() {
        return new CapabilityCredentialReference(UUID.randomUUID());
    }
}
