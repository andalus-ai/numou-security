package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.*;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.policy.*;
import tech.kayys.numou.security.domain.valueobject.ActionType;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.port.*;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

class PolicyEnforcingResourceAuthorizationPortTest {
    private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");
    private static final TenantId TENANT = TenantId.of(UUID.fromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));
    private static final Principal PRINCIPAL = Principal.of(
            PrincipalId.of(UUID.fromString("cccccccc-cccc-cccc-cccc-cccccccccccc")), "operator", TENANT);

    @Test
    void ownerDenialStopsBeforeGeneralPolicyEvaluation() {
        var policyCalled = new AtomicBoolean(false);
        var port = port(
                request -> Uni.createFrom().item(AccessDecision.deny("resource belongs to another owner")),
                PolicyEffect.ALLOW, policyCalled);

        var decision = port.evaluate(request()).await().indefinitely();

        assertFalse(decision.allowed());
        assertTrue(decision.reason().contains("another owner"));
        assertFalse(policyCalled.get());
    }

    @Test
    void bothOwnerAndGeneralPolicyMustAllow() {
        var port = port(
                request -> Uni.createFrom().item(AccessDecision.allow("owner confirmed tenant and lifecycle")),
                PolicyEffect.ALLOW, new AtomicBoolean());

        assertTrue(port.evaluate(request()).await().indefinitely().allowed());
    }

    @Test
    void explicitPolicyDenyOverridesOwnerAllow() {
        var port = port(
                request -> Uni.createFrom().item(AccessDecision.allow("owner confirmed resource")),
                PolicyEffect.DENY, new AtomicBoolean());

        var decision = port.evaluate(request()).await().indefinitely();

        assertFalse(decision.allowed());
        assertTrue(decision.reason().contains("EXPLICIT_DENY"));
    }

    @Test
    void collectionRequestNeverBecomesBooleanAllow() {
        var ownerCalled = new AtomicBoolean(false);
        var port = port(
                request -> {
                    ownerCalled.set(true);
                    return Uni.createFrom().item(AccessDecision.allow("unbounded"));
                },
                PolicyEffect.ALLOW, new AtomicBoolean());

        var decision = port.evaluate(AccessRequest.of(
                PRINCIPAL, TENANT, ActionType.READ, "accounting-ledger")).await().indefinitely();

        assertFalse(decision.allowed());
        assertFalse(ownerCalled.get());
        assertTrue(decision.reason().contains("bounded query-scope"));
    }

    @Test
    void mismatchedRequestPrincipalFailsBeforeOwnerEvaluation() {
        var ownerCalled = new AtomicBoolean(false);
        var foreign = Principal.of(PrincipalId.of(UUID.randomUUID()), "forged", TENANT);
        var port = port(
                request -> {
                    ownerCalled.set(true);
                    return Uni.createFrom().item(AccessDecision.allow("must not run"));
                },
                PolicyEffect.ALLOW, new AtomicBoolean());

        var mismatched = new AccessRequest(foreign, TENANT, ActionType.READ,
                "accounting-ledger", "ledger-1", "");

        assertThrows(SecurityException.class,
                () -> port.evaluate(mismatched).await().indefinitely());
        assertFalse(ownerCalled.get());
    }

    private static PolicyEnforcingResourceAuthorizationPort port(
            ResourceAuthorizationPort owner,
            PolicyEffect effect,
            AtomicBoolean policyCalled) {
        var verified = new VerifiedPrincipalContext(PRINCIPAL, TENANT);
        CurrentPrincipalContextPort current = () -> java.util.Optional.of(verified);
        PolicyEvaluationService evaluator = new PolicyEvaluationService(
                current,
                ignored -> Uni.createFrom().item(Set.of(PolicySubject.principal(PRINCIPAL.id().value().toString()))),
                (tenant, at) -> {
                    policyCalled.set(true);
                    return Uni.createFrom().item(List.of(policy(effect)));
                },
                record -> Uni.createFrom().voidItem(),
                new PolicyEvaluator(),
                Clock.fixed(NOW, ZoneOffset.UTC));
        return new PolicyEnforcingResourceAuthorizationPort(owner, evaluator, current);
    }

    private static AuthorizationPolicy policy(PolicyEffect effect) {
        var resource = PolicyResource.resourceInstance("accounting-ledger", "ledger-1");
        var permission = Permission.of("accounting-ledger", "read");
        var rule = new PolicyRule(UUID.randomUUID(), effect,
                PolicySubject.principal(PRINCIPAL.id().value().toString()),
                permission, resource, NOW.minusSeconds(60), null);
        return AuthorizationPolicy.draft(UUID.randomUUID(), TENANT, "test", List.of(rule),
                NOW.minusSeconds(60)).publish(NOW.minusSeconds(30));
    }

    private static AccessRequest request() {
        return new AccessRequest(PRINCIPAL, TENANT, ActionType.READ,
                "accounting-ledger", "ledger-1", "");
    }
}
