package tech.kayys.numou.security.domain.authorization;

import tech.kayys.numou.security.domain.authentication.ServiceExecutionIdentity;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.valueobject.ActionType;
import java.time.Instant;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Security-owned registration of a non-human workload principal.
 * This aggregate is authoritative configuration, not a token claim, and contains no credential material.
 */
public record ServiceRegistration(UUID registrationId, PrincipalId principalId, UUID tenantId,
        String serviceName, String trustedIssuer, Set<String> allowedAudiences,
        Set<ServiceCapabilityGrant> capabilities, ServiceRegistrationStatus status,
        Instant createdAt, Instant updatedAt, long revision) {
    public ServiceRegistration {
        Objects.requireNonNull(registrationId, "registrationId is required");
        Objects.requireNonNull(principalId, "principalId is required");
        Objects.requireNonNull(tenantId, "tenantId is required");
        serviceName = requireText(serviceName, "serviceName", 128);
        trustedIssuer = requireText(trustedIssuer, "trustedIssuer", 256);
        allowedAudiences = normalizedSet(allowedAudiences, "allowedAudiences", 256);
        if (allowedAudiences.isEmpty() || allowedAudiences.size() > 32)
            throw new IllegalArgumentException("allowedAudiences must contain 1..32 entries");
        capabilities = Set.copyOf(Objects.requireNonNull(capabilities, "capabilities are required"));
        if (capabilities.isEmpty() || capabilities.size() > 256)
            throw new IllegalArgumentException("capabilities must contain 1..256 entries");
        Objects.requireNonNull(status, "status is required");
        Objects.requireNonNull(createdAt, "createdAt is required");
        Objects.requireNonNull(updatedAt, "updatedAt is required");
        if (updatedAt.isBefore(createdAt)) throw new IllegalArgumentException("updatedAt cannot precede createdAt");
        if (revision < 0) throw new IllegalArgumentException("revision cannot be negative");
    }

    public boolean isActiveAt(Instant now) {
        Objects.requireNonNull(now, "now is required");
        return status == ServiceRegistrationStatus.ACTIVE && !now.isBefore(createdAt);
    }

    /** Exact binding to a verified assertion; service name alone is never an identity key. */
    public boolean matches(ServiceExecutionIdentity identity, Instant now) {
        Objects.requireNonNull(identity, "identity is required");
        return isActiveAt(now) && principalId.equals(identity.principalId())
                && tenantId.equals(identity.tenantId()) && serviceName.equals(identity.serviceName())
                && trustedIssuer.equals(identity.issuer()) && allowedAudiences.contains(identity.audience())
                && identity.isValidAt(now);
    }

    /** Both the verified scope and exact server-owned action/resource grant must match. */
    public boolean allows(ServiceExecutionIdentity identity, ActionType action, String resourceType, Instant now) {
        if (!matches(identity, now) || action == null || resourceType == null || resourceType.isBlank()) return false;
        return capabilities.stream().anyMatch(grant -> identity.scopes().contains(grant.requiredScope())
                && grant.matches(grant.requiredScope(), action, resourceType));
    }

    public ServiceRegistration suspend(Instant now) { return transition(ServiceRegistrationStatus.SUSPENDED, now, false); }

    public ServiceRegistration resume(Instant now) {
        if (status == ServiceRegistrationStatus.REVOKED)
            throw new IllegalStateException("A revoked service registration cannot be resumed");
        return transition(ServiceRegistrationStatus.ACTIVE, now, false);
    }

    public ServiceRegistration revoke(Instant now) { return transition(ServiceRegistrationStatus.REVOKED, now, true); }

    private ServiceRegistration transition(ServiceRegistrationStatus next, Instant now, boolean allowIdempotent) {
        Objects.requireNonNull(now, "now is required");
        if (now.isBefore(updatedAt)) throw new IllegalArgumentException("Lifecycle transition time cannot move backwards");
        if (status == ServiceRegistrationStatus.REVOKED) {
            if (allowIdempotent) return this;
            throw new IllegalStateException("A revoked service registration is terminal");
        }
        if (status == next) return this;
        return new ServiceRegistration(registrationId, principalId, tenantId, serviceName, trustedIssuer,
                allowedAudiences, capabilities, next, createdAt, now, Math.addExact(revision, 1));
    }

    private static Set<String> normalizedSet(Set<String> values, String field, int maxLength) {
        Objects.requireNonNull(values, field + " are required");
        return values.stream().map(value -> requireText(value, field, maxLength))
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
    }
    private static String requireText(String value, String field, int maxLength) {
        if (value == null || value.isBlank() || value.length() > maxLength
                || value.chars().anyMatch(Character::isISOControl)) throw new IllegalArgumentException(field + " is invalid");
        return value.trim();
    }
}
