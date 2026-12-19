package tech.kayys.numou.security.domain.authentication;

import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Claims returned only after a trusted workload-identity verifier has
 * authenticated the credential. This value is an identity assertion, not an
 * authorization decision and not proof of ownership of arbitrary resources.
 */
public record ServiceExecutionIdentity(
        PrincipalId principalId,
        UUID tenantId,
        String serviceName,
        String issuer,
        String audience,
        Set<String> scopes,
        String tokenId,
        Instant issuedAt,
        Instant expiresAt) {

    public ServiceExecutionIdentity {
        Objects.requireNonNull(principalId, "principalId is required");
        Objects.requireNonNull(tenantId, "tenantId is required");
        serviceName = requireText(serviceName, "serviceName", 128);
        issuer = requireText(issuer, "issuer", 256);
        audience = requireText(audience, "audience", 256);
        tokenId = requireText(tokenId, "tokenId", 128);
        Objects.requireNonNull(issuedAt, "issuedAt is required");
        Objects.requireNonNull(expiresAt, "expiresAt is required");
        if (!expiresAt.isAfter(issuedAt)) {
            throw new IllegalArgumentException("expiresAt must be after issuedAt");
        }
        if (scopes == null || scopes.isEmpty() || scopes.size() > 64) {
            throw new IllegalArgumentException("scopes must contain 1..64 entries");
        }
        scopes = Set.copyOf(scopes);
        scopes.forEach(scope -> requireText(scope, "scope", 128));
    }

    /** True only inside the credential's half-open validity interval. */
    public boolean isValidAt(Instant now) {
        Objects.requireNonNull(now, "now is required");
        return !now.isBefore(issuedAt) && now.isBefore(expiresAt);
    }

    /**
     * Checks the verified identity's tenant, audience, lifetime and delegated
     * scope. This is not a replacement for resource-level authorization.
     */
    public boolean permits(UUID expectedTenantId, String expectedAudience,
                           String requiredScope, Instant now) {
        if (expectedTenantId == null || expectedAudience == null || expectedAudience.isBlank()
                || requiredScope == null || requiredScope.isBlank()) {
            return false;
        }
        return tenantId.equals(expectedTenantId)
                && audience.equals(expectedAudience)
                && scopes.contains(requiredScope)
                && isValidAt(now);
    }

    private static String requireText(String value, String field, int maxLength) {
        if (value == null || value.isBlank() || value.length() > maxLength
                || value.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException(field + " must contain 1.." + maxLength + " printable characters");
        }
        return value;
    }
}
