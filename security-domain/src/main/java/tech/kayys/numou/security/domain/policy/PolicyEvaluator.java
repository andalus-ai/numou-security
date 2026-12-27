package tech.kayys.numou.security.domain.policy;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Pure deterministic evaluator for an already tenant-scoped set of effective policy revisions.
 *
 * <p>The caller is responsible for loading the authoritative effective revision of each policy
 * and resolving trusted principal/role/service subject references. This evaluator performs no
 * identity lookup, persistence, clock access, audit delivery or resource ownership lookup.
 */
public final class PolicyEvaluator {

    public PolicyEvaluationResult evaluate(
            PolicyEvaluationContext context,
            List<AuthorizationPolicy> effectivePolicies) {
        Objects.requireNonNull(context, "context cannot be null");
        if (effectivePolicies == null) {
            return PolicyEvaluationResult.deny(
                    PolicyEvaluationResult.Reason.INVALID_POLICY_SET, List.of());
        }

        Set<UUID> policyIds = new HashSet<>();
        List<UUID> matchedAllows = new ArrayList<>();
        List<UUID> matchedDenies = new ArrayList<>();

        for (AuthorizationPolicy policy : effectivePolicies) {
            if (policy == null) {
                return PolicyEvaluationResult.deny(
                        PolicyEvaluationResult.Reason.INVALID_POLICY_SET, List.of());
            }
            if (!context.tenantId().equals(policy.tenantId())) {
                return PolicyEvaluationResult.deny(
                        PolicyEvaluationResult.Reason.TENANT_MISMATCH, List.of());
            }
            if (!policyIds.add(policy.id())) {
                return PolicyEvaluationResult.deny(
                        PolicyEvaluationResult.Reason.AMBIGUOUS_POLICY_SET, List.of());
            }
            if (!policy.activeAt(context.evaluatedAt())) {
                continue;
            }

            for (PolicyRule rule : policy.rules()) {
                if (!matches(rule, context)) {
                    continue;
                }
                if (rule.effect() == PolicyEffect.DENY) {
                    matchedDenies.add(rule.id());
                } else {
                    matchedAllows.add(rule.id());
                }
            }
        }

        if (!matchedDenies.isEmpty()) {
            return PolicyEvaluationResult.deny(
                    PolicyEvaluationResult.Reason.EXPLICIT_DENY, sorted(matchedDenies));
        }
        if (!matchedAllows.isEmpty()) {
            return PolicyEvaluationResult.allow(sorted(matchedAllows));
        }
        return PolicyEvaluationResult.deny(PolicyEvaluationResult.Reason.NO_MATCH, List.of());
    }

    private boolean matches(PolicyRule rule, PolicyEvaluationContext context) {
        if (!rule.effectiveAt(context.evaluatedAt())) {
            return false;
        }
        if (!context.subjects().contains(rule.subject())) {
            return false;
        }
        if (!rule.permission().equals(context.permission())) {
            return false;
        }
        PolicyResource target = rule.resource();
        if (!target.resourceType().equals(context.resource().resourceType())) {
            return false;
        }
        return target.scope() == PolicyResourceScope.RESOURCE_TYPE
                || target.resourceId().equals(context.resource().resourceId());
    }

    private List<UUID> sorted(List<UUID> ids) {
        return ids.stream().distinct().sorted(Comparator.comparing(UUID::toString)).toList();
    }
}
