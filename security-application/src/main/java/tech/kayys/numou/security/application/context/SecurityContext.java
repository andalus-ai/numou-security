package tech.kayys.numou.security.application.context;

import tech.kayys.numou.security.domain.authorization.Principal;

import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * The <em>verified</em> identity of the current request: who is acting, inside
 * which tenant, with which roles.
 *
 * <p>Built only after token validation and tenant resolution. Application code
 * receives this instead of raw headers, so "trust the client's X-Tenant-Id" is
 * not expressible.
 */
public record SecurityContext(Principal principal, UUID tenantId, Set<String> roles, String clientIp,
                              String correlationId) {

    public SecurityContext {
        Objects.requireNonNull(principal, "principal cannot be null");
        Objects.requireNonNull(tenantId, "tenantId cannot be null");
        roles = roles == null ? Set.of() : Set.copyOf(roles);
        clientIp = clientIp == null ? "" : clientIp;
        if (correlationId != null && (correlationId.length() > 160
                || correlationId.chars().anyMatch(Character::isISOControl)))
            throw new IllegalArgumentException("correlationId must be at most 160 printable characters");
        if (correlationId != null && correlationId.isBlank()) correlationId = null;
    }

    /** Backwards-compatible constructor for callers without request correlation metadata. */
    public SecurityContext(Principal principal, UUID tenantId, Set<String> roles, String clientIp) {
        this(principal, tenantId, roles, clientIp, null);
    }

    public String actor() {
        return principal.handle();
    }

    public boolean hasRole(String role) {
        return roles.contains(role);
    }
}
