package tech.kayys.numou.security.domain.policy;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.domain.authorization.Permission;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class PolicyRuleTest {
    private final Instant start = Instant.parse("2026-01-01T00:00:00Z");

    @Test
    void validityWindowIsStartInclusiveAndEndExclusive() {
        var rule = new PolicyRule(UUID.randomUUID(), PolicyEffect.ALLOW,
                PolicySubject.principal("principal-1"), Permission.of("document", "read"),
                PolicyResource.resourceInstance("document", "doc-1"), start, start.plusSeconds(60));

        assertFalse(rule.effectiveAt(start.minusSeconds(1)));
        assertTrue(rule.effectiveAt(start));
        assertTrue(rule.effectiveAt(start.plusSeconds(59)));
        assertFalse(rule.effectiveAt(start.plusSeconds(60)));
    }

    @Test
    void instanceScopeRequiresAnIdentifier() {
        assertThrows(IllegalArgumentException.class,
                () -> new PolicyResource("document", PolicyResourceScope.RESOURCE_INSTANCE, ""));
    }

    @Test
    void typeScopeRejectsAnInstanceIdentifier() {
        assertThrows(IllegalArgumentException.class,
                () -> new PolicyResource("document", PolicyResourceScope.RESOURCE_TYPE, "doc-1"));
    }

    @Test
    void validityEndMustBeAfterStart() {
        assertThrows(IllegalArgumentException.class, () -> new PolicyRule(
                UUID.randomUUID(), PolicyEffect.DENY, PolicySubject.role("auditor"),
                Permission.of("document", "delete"), PolicyResource.resourceType("document"),
                start, start));
    }
}
