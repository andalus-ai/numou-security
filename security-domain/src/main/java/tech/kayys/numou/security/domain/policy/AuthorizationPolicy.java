package tech.kayys.numou.security.domain.policy;

import tech.kayys.numou.foundation.domain.tenant.TenantId;

import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Tenant-owned policy aggregate. Published revisions are immutable: changes create a new draft revision.
 * Persistence, authorization evaluation, identity resolution and audit delivery are outside this domain type.
 */
public record AuthorizationPolicy(
        UUID id,
        TenantId tenantId,
        String name,
        long revision,
        PolicyStatus status,
        List<PolicyRule> rules,
        Instant createdAt,
        Instant updatedAt) {

    public AuthorizationPolicy {
        Objects.requireNonNull(id, "id cannot be null");
        Objects.requireNonNull(tenantId, "tenantId cannot be null");
        name = required(name, "name");
        if (revision < 1) {
            throw new IllegalArgumentException("revision must be positive");
        }
        Objects.requireNonNull(status, "status cannot be null");
        rules = List.copyOf(Objects.requireNonNull(rules, "rules cannot be null"));
        if (rules.isEmpty()) {
            throw new IllegalArgumentException("policy must contain at least one rule");
        }
        Set<UUID> ruleIds = new HashSet<>();
        for (PolicyRule rule : rules) {
            Objects.requireNonNull(rule, "rules cannot contain null");
            if (!ruleIds.add(rule.id())) {
                throw new IllegalArgumentException("duplicate rule id: " + rule.id());
            }
        }
        Objects.requireNonNull(createdAt, "createdAt cannot be null");
        Objects.requireNonNull(updatedAt, "updatedAt cannot be null");
        if (updatedAt.isBefore(createdAt)) {
            throw new IllegalArgumentException("updatedAt cannot be before createdAt");
        }
    }

    public static AuthorizationPolicy draft(
            UUID id, TenantId tenantId, String name, List<PolicyRule> rules, Instant now) {
        return new AuthorizationPolicy(id, tenantId, name, 1, PolicyStatus.DRAFT, rules, now, now);
    }

    /** Publishes this draft. Publication never mutates an existing published revision. */
    public AuthorizationPolicy publish(Instant publishedAt) {
        Objects.requireNonNull(publishedAt, "publishedAt cannot be null");
        requireStatus(PolicyStatus.DRAFT, "Only a draft policy can be published");
        if (publishedAt.isBefore(createdAt)) {
            throw new IllegalArgumentException("publishedAt cannot be before createdAt");
        }
        return new AuthorizationPolicy(id, tenantId, name, revision, PolicyStatus.PUBLISHED,
                rules, createdAt, publishedAt);
    }

    /** Creates the next draft revision from a published policy. */
    public AuthorizationPolicy revise(String nextName, List<PolicyRule> nextRules, Instant revisedAt) {
        Objects.requireNonNull(revisedAt, "revisedAt cannot be null");
        requireStatus(PolicyStatus.PUBLISHED, "Only a published policy can be revised");
        if (revisedAt.isBefore(updatedAt)) {
            throw new IllegalArgumentException("revisedAt cannot be before updatedAt");
        }
        return new AuthorizationPolicy(id, tenantId, nextName, Math.addExact(revision, 1),
                PolicyStatus.DRAFT, nextRules, revisedAt, revisedAt);
    }

    /** Revokes this published revision. Revocation is terminal for the revision. */
    public AuthorizationPolicy revoke(Instant revokedAt) {
        Objects.requireNonNull(revokedAt, "revokedAt cannot be null");
        requireStatus(PolicyStatus.PUBLISHED, "Only a published policy can be revoked");
        if (revokedAt.isBefore(updatedAt)) {
            throw new IllegalArgumentException("revokedAt cannot be before updatedAt");
        }
        return new AuthorizationPolicy(id, tenantId, name, revision, PolicyStatus.REVOKED,
                rules, createdAt, revokedAt);
    }

    public boolean activeAt(Instant instant) {
        Objects.requireNonNull(instant, "instant cannot be null");
        return status == PolicyStatus.PUBLISHED && !instant.isBefore(updatedAt);
    }

    private void requireStatus(PolicyStatus expected, String message) {
        if (status != expected) {
            throw new IllegalStateException(message + "; current status is " + status);
        }
    }

    private static String required(String value, String name) {
        Objects.requireNonNull(value, name + " cannot be null");
        String normalized = value.trim();
        if (normalized.isEmpty()) {
            throw new IllegalArgumentException(name + " cannot be blank");
        }
        return normalized;
    }
}
