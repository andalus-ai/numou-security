package tech.kayys.numou.security.domain.capability;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Immutable security boundary for a bearer capability. The tenant, purpose and
 * resource are assigned by trusted application code at issuance and must be
 * matched exactly during resolution.
 */
public record CapabilityCredentialBinding(
        UUID tenantId,
        String purpose,
        String resourceType,
        String resourceId,
        Instant expiresAt) {

    public CapabilityCredentialBinding {
        Objects.requireNonNull(tenantId, "tenantId is required");
        purpose = requiredToken(purpose, "purpose");
        resourceType = requiredToken(resourceType, "resourceType");
        resourceId = Objects.requireNonNull(resourceId, "resourceId is required");
        if (resourceId.isBlank() || resourceId.length() > 256) {
            throw new IllegalArgumentException("resourceId must contain 1..256 characters");
        }
        Objects.requireNonNull(expiresAt, "expiresAt is required");
    }

    private static String requiredToken(String value, String name) {
        Objects.requireNonNull(value, name + " is required");
        if (!value.matches("[A-Z][A-Z0-9_]{1,63}")) {
            throw new IllegalArgumentException(name + " must be an uppercase capability identifier");
        }
        return value;
    }
}
