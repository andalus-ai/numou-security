package tech.kayys.numou.security.domain.policy;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.Permission;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class PolicyEvaluatorTest {
    private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");
    private static final TenantId TENANT = tenant("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
    private static final TenantId OTHER_TENANT = tenant("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");
    private static final PolicySubject PRINCIPAL = PolicySubject.principal("principal-1");
    private static final Permission PERMISSION = Permission.of("accounting-ledger", "read");
    private static final PolicyResource REQUEST_RESOURCE =
            PolicyResource.resourceInstance("accounting-ledger", "ledger-1");

    private final PolicyEvaluator evaluator = new PolicyEvaluator();

    @Test
    void explicitDenyOverridesMatchingAllowAcrossPolicies() {
        var allow = policy(TENANT, "allow", rule(PolicyEffect.ALLOW, PRINCIPAL,
                PolicyResource.resourceType("accounting-ledger"), NOW.minusSeconds(10), null));
        var deny = policy(TENANT, "deny", rule(PolicyEffect.DENY, PRINCIPAL,
                REQUEST_RESOURCE, NOW.minusSeconds(10), null));

        var result = evaluator.evaluate(context(TENANT, PRINCIPAL), List.of(allow, deny));

        assertFalse(result.allowed());
        assertEquals(PolicyEvaluationResult.Reason.EXPLICIT_DENY, result.reason());
        assertEquals(1, result.matchedRuleIds().size());
    }

    @Test
    void matchingAllowPermitsWhenNoDenyMatches() {
        var allow = policy(TENANT, "allow", rule(PolicyEffect.ALLOW, PRINCIPAL,
                REQUEST_RESOURCE, NOW.minusSeconds(10), null));

        var result = evaluator.evaluate(context(TENANT, PRINCIPAL), List.of(allow));

        assertTrue(result.allowed());
        assertEquals(PolicyEvaluationResult.Reason.ALLOW, result.reason());
    }

    @Test
    void noMatchingRuleDefaultsToDeny() {
        var allowForAnotherPrincipal = policy(TENANT, "allow", rule(PolicyEffect.ALLOW,
                PolicySubject.role("finance-admin"), REQUEST_RESOURCE, NOW.minusSeconds(10), null));

        var result = evaluator.evaluate(context(TENANT, PRINCIPAL), List.of(allowForAnotherPrincipal));

        assertFalse(result.allowed());
        assertEquals(PolicyEvaluationResult.Reason.NO_MATCH, result.reason());
    }

    @Test
    void typeRuleMatchesInstancesButInstanceRuleRequiresExactId() {
        var typeRule = policy(TENANT, "type", rule(PolicyEffect.ALLOW, PRINCIPAL,
                PolicyResource.resourceType("accounting-ledger"), NOW.minusSeconds(10), null));
        var instanceRule = policy(TENANT, "instance", rule(PolicyEffect.ALLOW, PRINCIPAL,
                PolicyResource.resourceInstance("accounting-ledger", "ledger-2"), NOW.minusSeconds(10), null));

        assertTrue(evaluator.evaluate(context(TENANT, PRINCIPAL), List.of(typeRule)).allowed());
        assertEquals(PolicyEvaluationResult.Reason.NO_MATCH,
                evaluator.evaluate(context(TENANT, PRINCIPAL), List.of(instanceRule)).reason());
    }

    @Test
    void validityWindowIsStartInclusiveAndEndExclusive() {
        var rule = rule(PolicyEffect.ALLOW, PRINCIPAL, REQUEST_RESOURCE,
                NOW, NOW.plusSeconds(10));
        var policy = policy(TENANT, "window", rule);

        assertTrue(evaluator.evaluate(contextAt(TENANT, PRINCIPAL, NOW), List.of(policy)).allowed());
        assertEquals(PolicyEvaluationResult.Reason.NO_MATCH,
                evaluator.evaluate(contextAt(TENANT, PRINCIPAL, NOW.plusSeconds(10)), List.of(policy)).reason());
    }

    @Test
    void inactivePoliciesAreIgnored() {
        var draft = AuthorizationPolicy.draft(UUID.randomUUID(), TENANT, "draft",
                List.of(rule(PolicyEffect.ALLOW, PRINCIPAL, REQUEST_RESOURCE, NOW.minusSeconds(10), null)),
                NOW.minusSeconds(20));

        assertEquals(PolicyEvaluationResult.Reason.NO_MATCH,
                evaluator.evaluate(context(TENANT, PRINCIPAL), List.of(draft)).reason());
    }

    @Test
    void crossTenantPolicyPoisonsTheWholeInputSet() {
        var valid = policy(TENANT, "valid", rule(PolicyEffect.ALLOW, PRINCIPAL,
                REQUEST_RESOURCE, NOW.minusSeconds(10), null));
        var foreign = policy(OTHER_TENANT, "foreign", rule(PolicyEffect.ALLOW, PRINCIPAL,
                REQUEST_RESOURCE, NOW.minusSeconds(10), null));

        assertEquals(PolicyEvaluationResult.Reason.TENANT_MISMATCH,
                evaluator.evaluate(context(TENANT, PRINCIPAL), List.of(valid, foreign)).reason());
    }

    @Test
    void duplicatePolicyRevisionIdsAreAmbiguousAndDeny() {
        var policy = policy(TENANT, "duplicate", rule(PolicyEffect.ALLOW, PRINCIPAL,
                REQUEST_RESOURCE, NOW.minusSeconds(10), null));

        assertEquals(PolicyEvaluationResult.Reason.AMBIGUOUS_POLICY_SET,
                evaluator.evaluate(context(TENANT, PRINCIPAL), List.of(policy, policy)).reason());
    }

    @Test
    void nullPolicySetDenies() {
        assertEquals(PolicyEvaluationResult.Reason.INVALID_POLICY_SET,
                evaluator.evaluate(context(TENANT, PRINCIPAL), null).reason());
    }

    @Test
    void ruleValidityAndPolicyPublicationAreBothRequired() {
        var futureRule = policy(TENANT, "future", rule(PolicyEffect.ALLOW, PRINCIPAL,
                REQUEST_RESOURCE, NOW.plusSeconds(1), null));

        assertEquals(PolicyEvaluationResult.Reason.NO_MATCH,
                evaluator.evaluate(context(TENANT, PRINCIPAL), List.of(futureRule)).reason());
    }

    private static PolicyEvaluationContext context(TenantId tenant, PolicySubject subject) {
        return contextAt(tenant, subject, NOW);
    }

    private static PolicyEvaluationContext contextAt(TenantId tenant, PolicySubject subject, Instant at) {
        return new PolicyEvaluationContext(tenant, Set.of(subject), PERMISSION, REQUEST_RESOURCE, at);
    }

    private static AuthorizationPolicy policy(TenantId tenant, String name, PolicyRule rule) {
        return AuthorizationPolicy.draft(UUID.randomUUID(), tenant, name, List.of(rule), NOW.minusSeconds(30))
                .publish(NOW.minusSeconds(20));
    }

    private static PolicyRule rule(PolicyEffect effect, PolicySubject subject, PolicyResource resource,
                                   Instant from, Instant until) {
        return new PolicyRule(UUID.randomUUID(), effect, subject, PERMISSION, resource, from, until);
    }

    private static TenantId tenant(String value) {
        return TenantId.of(UUID.fromString(value));
    }
}
