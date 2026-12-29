package tech.kayys.numou.security.domain.policy;

import tech.kayys.numou.security.domain.authorization.Permission;
import tech.kayys.numou.security.domain.valueobject.ActionType;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Pure compiler from effective policy revisions to bounded collection constraints.
 * No persistence, identity lookup, clock access, or audit side effects.
 */
public final class PolicyQueryEvaluator {

    public static final int MAX_EXPLICIT_RESOURCE_IDS = 10_000;

    public record Result(
            boolean allowed,
            boolean typeWideAllow,
            Set<String> allowedResourceIds,
            Set<String> deniedResourceIds,
            PolicyEvaluationResult.Reason reason,
            List<UUID> matchedRuleIds,
            Instant nextBoundary) {
        public Result {
            allowedResourceIds = Set.copyOf(Objects.requireNonNull(allowedResourceIds));
            deniedResourceIds = Set.copyOf(Objects.requireNonNull(deniedResourceIds));
            Objects.requireNonNull(reason);
            matchedRuleIds = List.copyOf(Objects.requireNonNull(matchedRuleIds));
        }
    }

    public Result evaluate(
            tech.kayys.numou.foundation.domain.tenant.TenantId tenantId,
            Set<PolicySubject> subjects,
            String resourceType,
            ActionType action,
            Instant evaluatedAt,
            List<AuthorizationPolicy> policies) {
        Objects.requireNonNull(tenantId, "tenantId cannot be null");
        subjects = Set.copyOf(Objects.requireNonNull(subjects, "subjects cannot be null"));
        if (subjects.isEmpty()) throw new IllegalArgumentException("trusted subjects are required");
        Objects.requireNonNull(resourceType, "resourceType cannot be null");
        String normalizedType = resourceType.trim().toLowerCase(java.util.Locale.ROOT);
        if (normalizedType.isEmpty()) throw new IllegalArgumentException("resourceType cannot be blank");
        Objects.requireNonNull(action, "action cannot be null");
        Objects.requireNonNull(evaluatedAt, "evaluatedAt cannot be null");
        if (policies == null) return denied(PolicyEvaluationResult.Reason.INVALID_POLICY_SET, Set.of(), Set.of(), List.of(), null);

        Permission permission = Permission.of(action, normalizedType);
        Set<UUID> policyIds = new HashSet<>();
        Set<UUID> ruleIds = new HashSet<>();
        Set<String> allows = new HashSet<>();
        Set<String> denies = new HashSet<>();
        List<UUID> matched = new ArrayList<>();
        boolean typeAllow = false;
        boolean typeDeny = false;
        Instant nextBoundary = null;

        for (AuthorizationPolicy policy : policies) {
            if (policy == null) return denied(PolicyEvaluationResult.Reason.INVALID_POLICY_SET, Set.of(), Set.of(), List.of(), null);
            if (!tenantId.equals(policy.tenantId())) return denied(PolicyEvaluationResult.Reason.TENANT_MISMATCH, Set.of(), Set.of(), List.of(), null);
            if (!policyIds.add(policy.id())) return denied(PolicyEvaluationResult.Reason.AMBIGUOUS_POLICY_SET, Set.of(), Set.of(), List.of(), null);
            if (policy.status() != PolicyStatus.PUBLISHED) return denied(PolicyEvaluationResult.Reason.INVALID_POLICY_SET, Set.of(), Set.of(), List.of(), null);
            if (!policy.activeAt(evaluatedAt)) {
                if (policy.updatedAt().isAfter(evaluatedAt)) nextBoundary = earlier(nextBoundary, policy.updatedAt());
                continue;
            }

            for (PolicyRule rule : policy.rules()) {
                if (!ruleIds.add(rule.id())) return denied(PolicyEvaluationResult.Reason.AMBIGUOUS_POLICY_SET, Set.of(), Set.of(), List.of(), null);
                if (!subjects.contains(rule.subject()) || !permission.equals(rule.permission())
                        || !normalizedType.equals(rule.resource().resourceType())) continue;

                if (rule.validFrom().isAfter(evaluatedAt)) nextBoundary = earlier(nextBoundary, rule.validFrom());
                if (rule.validUntil() != null && rule.validUntil().isAfter(evaluatedAt)) {
                    nextBoundary = earlier(nextBoundary, rule.validUntil());
                }
                if (!rule.effectiveAt(evaluatedAt)) continue;

                matched.add(rule.id());
                boolean typeScope = rule.resource().scope() == PolicyResourceScope.RESOURCE_TYPE;
                if (rule.effect() == PolicyEffect.DENY) {
                    if (typeScope) typeDeny = true;
                    else denies.add(rule.resource().resourceId());
                } else if (typeScope) {
                    typeAllow = true;
                } else {
                    allows.add(rule.resource().resourceId());
                }
            }
        }

        if (typeDeny) return denied(PolicyEvaluationResult.Reason.EXPLICIT_DENY, allows, denies, matched, nextBoundary);
        allows.removeAll(denies);
        if (!typeAllow && allows.isEmpty()) {
            return denied(matched.isEmpty() ? PolicyEvaluationResult.Reason.NO_MATCH
                    : PolicyEvaluationResult.Reason.EXPLICIT_DENY, allows, denies, matched, nextBoundary);
        }
        if (allows.size() + denies.size() > MAX_EXPLICIT_RESOURCE_IDS) {
            return denied(PolicyEvaluationResult.Reason.INVALID_POLICY_SET, Set.of(), Set.of(), matched, nextBoundary);
        }
        return new Result(true, typeAllow, allows, denies,
                PolicyEvaluationResult.Reason.ALLOW, sorted(matched), nextBoundary);
    }

    private static Result denied(PolicyEvaluationResult.Reason reason, Set<String> allows,
                                 Set<String> denies, List<UUID> matched, Instant boundary) {
        return new Result(false, false, Set.of(), Set.of(), reason, sorted(matched), boundary);
    }

    private static Instant earlier(Instant current, Instant candidate) {
        return current == null || candidate.isBefore(current) ? candidate : current;
    }

    private static List<UUID> sorted(List<UUID> ids) {
        return ids.stream().distinct().sorted(Comparator.comparing(UUID::toString)).toList();
    }
}
