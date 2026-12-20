package tech.kayys.numou.security.credential.domain;

import java.util.Objects;
import java.util.UUID;

/** Public opaque reference; it is not the bearer secret. */
public record CapabilityCredentialId(UUID value) {
    public CapabilityCredentialId { Objects.requireNonNull(value, "value is required"); }
    public static CapabilityCredentialId generate() { return new CapabilityCredentialId(UUID.randomUUID()); }
    public static CapabilityCredentialId of(UUID value) { return new CapabilityCredentialId(value); }
    @Override public String toString() { return value.toString(); }
}
