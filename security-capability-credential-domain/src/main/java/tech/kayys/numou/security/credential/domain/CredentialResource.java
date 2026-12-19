package tech.kayys.numou.security.credential.domain;

import java.util.Objects;
import java.util.UUID;

/** Immutable tenant/resource binding for a capability credential. */
public record CredentialResource(UUID tenantId, String resourceType, String resourceId) {
    public CredentialResource {
        Objects.requireNonNull(tenantId, "tenantId is required");
        resourceType = require(resourceType, "resourceType", 80);
        resourceId = require(resourceId, "resourceId", 200);
    }
    private static String require(String value, String field, int max) {
        if (value == null || value.isBlank() || value.length() > max)
            throw new IllegalArgumentException(field + " must contain 1.." + max + " characters");
        return value;
    }
}
