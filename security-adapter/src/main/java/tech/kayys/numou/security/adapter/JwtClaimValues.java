package tech.kayys.numou.security.adapter;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;

/**
 * Strict parsing for identity-bearing JWT claims after the Quarkus OIDC layer
 * has validated the token signature and standard token constraints.
 *
 * <p>Malformed identity claims are not treated as absent: doing so can silently
 * downgrade a tenant-scoped token into a different tenant-selection path.
 */
final class JwtClaimValues {

    private JwtClaimValues() {
    }

    static String requiredSubject(String subject) {
        if (subject == null || subject.isBlank()) {
            throw new IllegalArgumentException("JWT subject is required");
        }
        return subject;
    }

    static UUID optionalUuid(Object value, String claimName) {
        if (value == null) {
            return null;
        }
        try {
            return UUID.fromString(value.toString());
        } catch (IllegalArgumentException invalid) {
            throw new IllegalArgumentException("Malformed UUID claim: " + claimName, invalid);
        }
    }

    static Set<UUID> tenantMemberships(Object value, String claimName) {
        if (value == null) {
            return Set.of();
        }
        if (!(value instanceof Collection<?> memberships)) {
            throw new IllegalArgumentException("Tenant membership claim must be a collection: " + claimName);
        }
        final Set<UUID> tenants = new LinkedHashSet<>();
        for (Object membership : memberships) {
            if (membership == null) {
                throw new IllegalArgumentException("Null tenant membership in claim: " + claimName);
            }
            tenants.add(optionalUuid(membership, claimName));
        }
        return Set.copyOf(tenants);
    }
}
