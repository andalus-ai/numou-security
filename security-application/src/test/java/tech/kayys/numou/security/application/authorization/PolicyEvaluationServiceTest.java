package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.Permission;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.policy.*;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.port.*;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class PolicyEvaluationServiceTest {
    private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");
    private static final TenantId TENANT = TenantId.of(UUID.fromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));
    private static final PrincipalId PRINCIPAL_ID = PrincipalId.of(UUID.fromString("cccccccc-cccc-cccc-cccc-cccccccccccc"));
    private static final Permission PERMISSION = Permission.of("accounting-ledger", "read");
    private static final PolicyResource RESOURCE = PolicyResource.resourceInstance("accounting-ledger", "ledger-1");

    @Test
    void derivesTenantAndPrincipalFromVerifiedContextAndAuditsBeforeReturning() {
        var principal = Principal.of(PRINCIPAL_ID, "operator", TENANT);
        var verified = new VerifiedPrincipalContext(principal, TENANT);
        var policy = AuthorizationPolicy.draft(UUID.randomUUID(), TENANT, "reader",
                List.of(rule(PolicyEffect.ALLOW)), NOW.minusSeconds(20)).publish(NOW.minusSeconds(10));
        var audit = new AtomicReference<PolicyDecisionAuditRecord>();
        var service = service(verified, List.of(policy), record -> {
            audit.set(record);
            return Uni.createFrom().voidItem();
        });

        var result = service.evaluate(command()).await().indefinitely();

        assertTrue(result.allowed());
        assertNotNull(audit.get());
        assertEquals(TENANT, audit.get().tenantId());
        assertEquals(PRINCIPAL_ID, audit.get().principalId());
        assertEquals(PolicyEvaluationResult.Outcome.ALLOW, audit.get().outcome());
    }

    @Test
    void servicePrincipalCannotUseHumanTenantPolicyPath() {
        var servicePrincipal = Principal.service(PRINCIPAL_ID, "ledger-worker");
        var verified = new VerifiedPrincipalContext(servicePrincipal, TENANT);
        var service = service(verified, List.of(), record -> Uni.createFrom().voidItem());

        assertThrows(SecurityException.class,
                () -> service.evaluate(command()).await().indefinitely());
    }

    @Test
    void auditFailurePreventsDecisionFromBeingReturned() {
        var principal = Principal.of(PRINCIPAL_ID, "operator", TENANT);
        var verified = new VerifiedPrincipalContext(principal, TENANT);
        var policy = AuthorizationPolicy.draft(UUID.randomUUID(), TENANT, "reader",
                List.of(rule(PolicyEffect.ALLOW)), NOW.minusSeconds(20)).publish(NOW.minusSeconds(10));
        var service = service(verified, List.of(policy), record ->
                Uni.createFrom().failure(new IllegalStateException("audit unavailable")));

        assertThrows(IllegalStateException.class,
                () -> service.evaluate(command()).await().indefinitely());
    }

    @Test
    void missingVerifiedContextFailsClosed() {
        var service = new PolicyEvaluationService(
                java.util.Optional::<VerifiedPrincipalContext>empty,
                ignored -> Uni.createFrom().item(Set.of()),
                (tenant, at) -> Uni.createFrom().item(List.of()),
                record -> Uni.createFrom().voidItem(),
                new PolicyEvaluator(),
                Clock.fixed(NOW, ZoneOffset.UTC));

        assertThrows(IllegalStateException.class,
                () -> service.evaluate(command()).await().indefinitely());
    }

    @Test
    void policyReadFailureDoesNotFallBackToLegacyGrants() {
        var principal = Principal.of(PRINCIPAL_ID, "operator", TENANT);
        var verified = new VerifiedPrincipalContext(principal, TENANT);
        var service = new PolicyEvaluationService(
                () -> java.util.Optional.of(verified),
                ignored -> Uni.createFrom().item(Set.of()),
                (tenant, at) -> Uni.createFrom().failure(new IllegalStateException("store unavailable")),
                record -> Uni.createFrom().voidItem(),
                new PolicyEvaluator(),
                Clock.fixed(NOW, ZoneOffset.UTC));

        assertThrows(IllegalStateException.class,
                () -> service.evaluate(command()).await().indefinitely());
    }

    private static PolicyEvaluationService service(
            VerifiedPrincipalContext verified,
            List<AuthorizationPolicy> policies,
            java.util.function.Function<PolicyDecisionAuditRecord, Uni<Void>> audit) {
        return new PolicyEvaluationService(
                () -> java.util.Optional.of(verified),
                ignored -> Uni.createFrom().item(Set.of(PolicySubject.role("ledger-reader"))),
                (tenant, at) -> Uni.createFrom().item(policies),
                audit::apply,
                new PolicyEvaluator(),
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static PolicyEvaluationCommand command() {
        return new PolicyEvaluationCommand(PERMISSION, RESOURCE);
    }

    private static PolicyRule rule(PolicyEffect effect) {
        return new PolicyRule(UUID.randomUUID(), effect,
                PolicySubject.principal(PRINCIPAL_ID.value().toString()),
                PERMISSION, RESOURCE, NOW.minusSeconds(30), null);
    }
}
