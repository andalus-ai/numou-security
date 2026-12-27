package tech.kayys.numou.security.spi.context;

import java.util.Objects;

/** Exact platform permission/resource tuple. Deliberately contains no tenant field. */
public record PlatformAccessRequest(String permission, String resourceType, String resourceId) {
    public PlatformAccessRequest {
        permission = requireText(permission, "permission");
        resourceType = requireText(resourceType, "resourceType");
        resourceId = requireText(resourceId, "resourceId");
    }
    private static String requireText(String value, String name) {
        Objects.requireNonNull(value, name + " cannot be null");
        if (value.isBlank()) throw new IllegalArgumentException(name + " cannot be blank");
        return value;
    }
}
