package tech.kayys.numou.security.domain.authorization;

import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authentication.ServiceExecutionIdentity;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.valueobject.ActionType;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Security-owned, tenant-bound registration for a non-human workload principal.
 *
 * <p>This aggregate binds a verified principal to its trusted issuer, service
 * identity and allowed audiences, and stores server-owned scope-to-action/
 * resource-type grants. It does not authenticate credentials and does not
 * grant access to resource instances. Authentication is performed by the
 * workload verifier; resource ownership remains with the resource-owning
 * capability.
 */
public record ServicePrincipalRegistration(
        UUID id,
        TenantId tenantId,
        PrincipalId principalId,
        String serviceName,
        String issuer,
        Set<String> audiences,
        Set<ServiceCapabilityGrant> capabilities,
        ServiceRegistrationStatus status,
        Instant effectiveAt,
        Instant expiresAt,
        Instant createdAt,
        Instant updatedAt,
        Instant revokedAt,
        long version) {

    public ServicePrincipalRegistration {
        Objects.requireNonNull(id, "id is required");
        Objects.requireNonNull(tenantId, "tenantId is required");
        Objects.requireNonNull(principalId, "principalId is required");
        serviceName = requireText(serviceName, "serviceName", 128);
        issuer = requireText(issuer, "issuer", 256);
        Objects.requireNonNull(audiences, "audiences are required");
        if (audiences.isEmpty() || audiences.size() > 16) {
            throw new IllegalArgumentException("audiences must contain 1..16 entries");
        }
        audiences = audiences.stream()
                .map(audience -> requireText(audience, "audience", 256))
                .collect(Collectors.toUnmodifiableSet());
        Objects.requireNonNull(capabilities, "capabilities are required");
        if (capabilities.size() > 256) {
            throw new IllegalArgumentException("capabilities cannot exceed 256 entries");
        }
        capabilities = Set.copyOf(capabilities);
        Objects.requireNonNull(status, "status is required");
        Objects.requireNonNull(effectiveAt, "effectiveAt is required");
        Objects.requireNonNull(createdAt, "createdAt is required");
        Objects.requireNonNull(updatedAt, "updatedAt is required");
        if (updatedAt.isBefore(createdAt)) {
            throw new IllegalArgumentException("updatedAt cannot precede createdAt");
        }
        if (expiresAt != null && (!expiresAt.isAfter(effectiveAt) || !expiresAt.isAfter(createdAt))) {
            throw new IllegalArgumentException("expiresAt must be after effectiveAt and createdAt");
        }
        if (status == ServiceRegistrationStatus.REVOKED) {
            Objects.requireNonNull(revokedAt, "revokedAt is required for revoked registrations");
            if (revokedAt.isBefore(createdAt) || revokedAt.isAfter(updatedAt)) {
                throw new IllegalArgumentException("revokedAt must be between createdAt and updatedAt");
            }
        } else if (revokedAt != null) {
            throw new IllegalArgumentException("revokedAt is only valid for revoked registrations");
        }
        if (version < 0) {
            throw new IllegalArgumentException("version cannot be negative");
        }
    }

    public static ServicePrincipalRegistration register(
            TenantId tenantId,
            PrincipalId principalId,
            String serviceName,
            String issuer,
            Set<String> audiences,
            Set<ServiceCapabilityGrant> capabilities,
            Instant effectiveAt,
            Instant expiresAt,
            Instant createdAt) {
        return new ServicePrincipalRegistration(UUID.randomUUID(), tenantId, principalId,
                serviceName, issuer, audiences, capabilities, ServiceRegistrationStatus.ACTIVE,
                effectiveAt, expiresAt, createdAt, createdAt, null, 0);
    }

    /** Registration must be active and within its own effective interval. */
    public boolean isActiveAt(Instant now) {
        Objects.requireNonNull(now, "now is required");
        return status == ServiceRegistrationStatus.ACTIVE
                && !now.isBefore(effectiveAt)
                && (expiresAt == null || now.isBefore(expiresAt));
    }

    /**
     * Exact identity/registration match. The expected audience is supplied by
     * trusted server configuration, never by the workload request.
     */
    public boolean matches(ServiceExecutionIdentity identity, String expectedAudience, Instant now) {
        if (identity == null || expectedAudience == null || expectedAudience.isBlank() || now == null) {
            return false;
        }
        return isActiveAt(now)
                && principalId.equals(identity.principalId())
                && tenantId.value().equals(identity.tenantId())
                && serviceName.equals(identity.serviceName())
                && issuer.equals(identity.issuer())
                && audiences.contains(expectedAudience)
                && expectedAudience.equals(identity.audience())
                && identity.isValidAt(now);
    }

    /**
     * True only when the registration is valid and its server-owned grant
     * exactly maps a delegated identity scope to this action/resource type.
     * This does not authorize a concrete resource ID or collection query.
     */
    public boolean grants(ServiceExecutionIdentity identity, String expectedAudience,
                          ActionType action, String resourceType, Instant now) {
        if (!matches(identity, expectedAudience, now) || action == null || resourceType == null) {
            return false;
        }
        return capabilities.stream().anyMatch(grant ->
                identity.scopes().contains(grant.requiredScope())
                        && grant.matches(grant.requiredScope(), action, resourceType));
    }

    public ServicePrincipalRegistration grant(ServiceCapabilityGrant grant, Instant at) {
        Objects.requireNonNull(grant, "grant is required");
        requireMonotonicTime(at);
        if (status == ServiceRegistrationStatus.REVOKED) {
            throw new IllegalStateException("Cannot change capabilities of a revoked service registration");
        }
        if (capabilities.contains(grant)) {
            return this;
        }
        var next = new java.util.HashSet<>(capabilities);
        next.add(grant);
        return copy(next, status, updatedAtFor(at), null);
    }

    public ServicePrincipalRegistration removeGrant(ServiceCapabilityGrant grant, Instant at) {
        Objects.requireNonNull(grant, "grant is required");
        requireMonotonicTime(at);
        if (status == ServiceRegistrationStatus.REVOKED) {
            throw new IllegalStateException("Cannot change capabilities of a revoked service registration");
        }
        if (!capabilities.contains(grant)) {
            return this;
        }
        var next = new java.util.HashSet<>(capabilities);
        next.remove(grant);
        return copy(next, status, updatedAtFor(at), null);
    }

    public ServicePrincipalRegistration suspend(Instant at) {
        requireMonotonicTime(at);
        if (status == ServiceRegistrationStatus.REVOKED) {
            throw new IllegalStateException("A revoked service registration cannot be suspended");
        }
        if (status == ServiceRegistrationStatus.SUSPENDED) {
            return this;
        }
        return copy(capabilities, ServiceRegistrationStatus.SUSPENDED, updatedAtFor(at), null);
    }

    public ServicePrincipalRegistration activate(Instant at) {
        requireMonotonicTime(at);
        if (status == ServiceRegistrationStatus.REVOKED) {
            throw new IllegalStateException("A revoked service registration cannot be reactivated");
        }
        if (status == ServiceRegistrationStatus.ACTIVE) {
            return this;
        }
        if (expiresAt != null && !at.isBefore(expiresAt)) {
            throw new IllegalStateException("An expired service registration cannot be reactivated");
        }
        return copy(capabilities, ServiceRegistrationStatus.ACTIVE, updatedAtFor(at), null);
    }

    public ServicePrincipalRegistration revoke(Instant at) {
        requireMonotonicTime(at);
        if (status == ServiceRegistrationStatus.REVOKED) {
            return this;
        }
        return copy(capabilities, ServiceRegistrationStatus.REVOKED, updatedAtFor(at), at);
    }

    private ServicePrincipalRegistration copy(Set<ServiceCapabilityGrant> nextCapabilities,
            ServiceRegistrationStatus nextStatus, Instant at, Instant nextRevokedAt) {
        return new ServicePrincipalRegistration(id, tenantId, principalId, serviceName, issuer,
                audiences, nextCapabilities, nextStatus, effectiveAt, expiresAt, createdAt,
                at, nextRevokedAt, version + 1);
    }

    private Instant updatedAtFor(Instant at) {
        return at.isAfter(updatedAt) ? at : updatedAt;
    }

    private void requireMonotonicTime(Instant at) {
        Objects.requireNonNull(at, "transition time is required");
        if (at.isBefore(updatedAt) || at.isBefore(createdAt)) {
            throw new IllegalArgumentException("transition time cannot precede the last update");
        }
    }

    private static String requireText(String value, String field, int maxLength) {
        if (value == null || value.isBlank() || value.length() > maxLength
                || value.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException(field + " must contain 1.." + maxLength + " printable characters");
        }
        return value.trim();
    }
}
