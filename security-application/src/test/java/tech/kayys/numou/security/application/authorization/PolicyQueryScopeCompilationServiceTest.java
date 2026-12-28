package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.policy.*;
import tech.kayys.numou.security.domain.valueobject.ActionType;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.port.*;
import tech.kayys.numou.security.spi.query.PolicyQueryScope;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class PolicyQueryScopeCompilationServiceTest {
    private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");
    private static final TenantId TENANT = TenantId.of(UUID.fromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));
    private static final PrincipalId PRINCIPAL = PrincipalId.of(UUID.fromString("cccccccc-cccc-cccc-cccc-cccccccccccc"));
    private static final PolicySubject SUBJECT = PolicySubject.principal(PRINCIPAL.value().toString());

    @Test
    void compilesTypeWideAllowAndInstanceDenies() {
        var f = fixture(List.of(policy(
                rule(PolicyEffect.ALLOW, PolicyResource.resourceType("invoice")),
                rule(PolicyEffect.DENY, PolicyResource.resourceInstance("invoice", "inv-9")))));
        var scope = f.service.compileScope(f.context, "invoice", ActionType.READ).await().indefinitely();
        assertTrue(scope.typeWideAllow());
        assertEquals(Set.of("inv-9"), scope.deniedResourceIds());
        assertTrue(scope.allowedResourceIds().isEmpty());
        assertTrue(scope.expiresAt().isBefore(NOW.plusSeconds(301)));
        assertEquals(PolicyEvaluationResult.Outcome.ALLOW, f.audit.get().outcome());
    }

    @Test
    void compilesInstanceAllowWithoutGrantingWholeType() {
        var f = fixture(List.of(policy(
                rule(PolicyEffect.ALLOW, PolicyResource.resourceInstance("invoice", "inv-1")),
                rule(PolicyEffect.ALLOW, PolicyResource.resourceInstance("invoice", "inv-2")))));
        var scope = f.service.compileScope(f.context, "invoice", ActionType.READ).await().indefinitely();
        assertFalse(scope.typeWideAllow());
        assertEquals(Set.of("inv-1", "inv-2"), scope.allowedResourceIds());
    }

    @Test
    void instanceDenyOverridesInstanceAllowForSameResource() {
        var f = fixture(List.of(policy(
                rule(PolicyEffect.ALLOW, PolicyResource.resourceInstance("invoice", "inv-1")),
                rule(PolicyEffect.DENY, PolicyResource.resourceInstance("invoice", "inv-1")))));
        assertThrows(SecurityException.class,
                () -> f.service.compileScope(f.context, "invoice", ActionType.READ).await().indefinitely());
        assertEquals(PolicyEvaluationResult.Outcome.DENY, f.audit.get().outcome());
    }

    @Test
    void typeWideDenyOverridesTypeWideAndInstanceAllows() {
        var f = fixture(List.of(policy(
                rule(PolicyEffect.ALLOW, PolicyResource.resourceType("invoice")),
                rule(PolicyEffect.ALLOW, PolicyResource.resourceInstance("invoice", "inv-1")),
                rule(PolicyEffect.DENY, PolicyResource.resourceType("invoice")))));
        assertThrows(SecurityException.class,
                () -> f.service.compileScope(f.context, "invoice", ActionType.READ).await().indefinitely());
    }

    @Test
    void defaultDenyIsAuditedAndFailsClosed() {
        var f = fixture(List.of());
        assertThrows(SecurityException.class,
                () -> f.service.compileScope(f.context, "invoice", ActionType.READ).await().indefinitely());
        assertEquals(PolicyEvaluationResult.Reason.NO_MATCH, f.audit.get().reason());
    }

    @Test
    void foreignTenantSnapshotIsDenied() {
        var otherTenant = TenantId.of(UUID.randomUUID());
        var foreign = AuthorizationPolicy.draft(UUID.randomUUID(), otherTenant, "foreign",
                List.of(rule(PolicyEffect.ALLOW, PolicyResource.resourceType("invoice"))), NOW.minusSeconds(10))
                .publish(NOW.minusSeconds(5));
        var f = fixture(List.of(foreign));
        assertThrows(SecurityException.class,
                () -> f.service.compileScope(f.context, "invoice", ActionType.READ).await().indefinitely());
        assertEquals(PolicyEvaluationResult.Reason.TENANT_MISMATCH, f.audit.get().reason());
    }

    @Test
    void auditFailurePreventsScopeEmission() {
        var f = fixture(List.of(policy(rule(PolicyEffect.ALLOW, PolicyResource.resourceType("invoice")))),
                record -> Uni.createFrom().failure(new IllegalStateException("audit unavailable")));
        assertThrows(IllegalStateException.class,
                () -> f.service.compileScope(f.context, "invoice", ActionType.READ).await().indefinitely());
    }

    @Test
    void futureDenyActivationExpiresCurrentScopeAtBoundary() {
        var futureDeny = new PolicyRule(UUID.randomUUID(), PolicyEffect.DENY, SUBJECT,
                tech.kayys.numou.security.domain.authorization.Permission.of("invoice", "read"),
                PolicyResource.resourceType("invoice"), NOW.plusSeconds(30), null);
        var f = fixture(List.of(policy(
                rule(PolicyEffect.ALLOW, PolicyResource.resourceType("invoice")), futureDeny)));
        var scope = f.service.compileScope(f.context, "invoice", ActionType.READ).await().indefinitely();
        assertEquals(NOW.plusSeconds(30), scope.expiresAt());
    }

    private static Fixture fixture(List<AuthorizationPolicy> policies) {
        return fixture(policies, record -> {
            var ref = CURRENT_AUDIT.get();
            if (ref != null) ref.set(record);
            return Uni.createFrom().voidItem();
        });
    }

    private static final ThreadLocal<AtomicReference<PolicyDecisionAuditRecord>> CURRENT_AUDIT = new ThreadLocal<>();

    private static Fixture fixture(List<AuthorizationPolicy> policies,
            java.util.function.Function<PolicyDecisionAuditRecord, Uni<Void>> auditWriter) {
        var context = new VerifiedPrincipalContext(Principal.of(PRINCIPAL, "operator", TENANT), TENANT);
        var audit = new AtomicReference<PolicyDecisionAuditRecord>();
        var service = new PolicyQueryScopeCompilationService(
                () -> java.util.Optional.of(context),
                ignored -> Uni.createFrom().item(Set.of()),
                (tenant, at) -> Uni.createFrom().item(policies),
                record -> { audit.set(record); return auditWriter.apply(record); },
                new PolicyQueryEvaluator(), Clock.fixed(NOW, ZoneOffset.UTC));
        return new Fixture(context, service, audit);
    }

    private static AuthorizationPolicy policy(PolicyRule... rules) {
        return AuthorizationPolicy.draft(UUID.randomUUID(), TENANT, "query-policy",
                List.of(rules), NOW.minusSeconds(20)).publish(NOW.minusSeconds(10));
    }

    private static PolicyRule rule(PolicyEffect effect, PolicyResource resource) {
        return new PolicyRule(UUID.randomUUID(), effect, SUBJECT,
                tech.kayys.numou.security.domain.authorization.Permission.of("invoice", "read"),
                resource, NOW.minusSeconds(5), null);
    }

    private record Fixture(VerifiedPrincipalContext context,
                           PolicyQueryScopeCompilationService service,
                           AtomicReference<PolicyDecisionAuditRecord> audit) {}
}
