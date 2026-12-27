package tech.kayys.numou.security.domain.policy;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.Permission;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class AuthorizationPolicyTest {
    private static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");
    private static final TenantId TENANT = TenantId.of(UUID.fromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));

    private PolicyRule rule() {
        return new PolicyRule(
                UUID.fromString("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"),
                PolicyEffect.ALLOW,
                PolicySubject.role("finance-operator"),
                Permission.of("accounting-ledger", "read"),
                PolicyResource.resourceInstance("accounting-ledger", "ledger-1"),
                T0,
                null);
    }

    @Test
    void draftCanBePublishedAndRevisedWithoutMutatingPriorRevision() {
        var draft = AuthorizationPolicy.draft(UUID.randomUUID(), TENANT, "Ledger readers", List.of(rule()), T0);

        var published = draft.publish(T0.plusSeconds(10));
        assertEquals(PolicyStatus.DRAFT, draft.status());
        assertEquals(PolicyStatus.PUBLISHED, published.status());
        assertTrue(published.activeAt(T0.plusSeconds(10)));

        var nextDraft = published.revise("Ledger readers v2", List.of(rule()), T0.plusSeconds(20));
        assertEquals(1, published.revision());
        assertEquals(PolicyStatus.PUBLISHED, published.status());
        assertEquals(2, nextDraft.revision());
        assertEquals(PolicyStatus.DRAFT, nextDraft.status());
    }

    @Test
    void onlyPublishedRevisionCanBeRevokedAndRevokedRevisionIsNotActive() {
        var published = AuthorizationPolicy.draft(UUID.randomUUID(), TENANT, "Ledger readers", List.of(rule()), T0)
                .publish(T0.plusSeconds(1));

        var revoked = published.revoke(T0.plusSeconds(2));

        assertEquals(PolicyStatus.PUBLISHED, published.status());
        assertEquals(PolicyStatus.REVOKED, revoked.status());
        assertFalse(revoked.activeAt(T0.plusSeconds(3)));
        assertThrows(IllegalStateException.class, () -> revoked.revoke(T0.plusSeconds(4)));
    }

    @Test
    void draftMustContainRulesAndRuleIdsMustBeUnique() {
        assertThrows(IllegalArgumentException.class,
                () -> AuthorizationPolicy.draft(UUID.randomUUID(), TENANT, "Empty", List.of(), T0));

        var duplicate = rule();
        assertThrows(IllegalArgumentException.class,
                () -> AuthorizationPolicy.draft(UUID.randomUUID(), TENANT, "Duplicate", List.of(duplicate, duplicate), T0));
    }
}
