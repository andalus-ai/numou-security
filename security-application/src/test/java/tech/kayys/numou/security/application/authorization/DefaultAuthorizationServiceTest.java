package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.AccessDecision;
import tech.kayys.numou.security.domain.authorization.AccessRequest;
import tech.kayys.numou.security.domain.authorization.Permission;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.valueobject.ActionType;
import tech.kayys.numou.security.domain.valueobject.Decision;
import tech.kayys.numou.security.spi.port.PolicyPort;
import tech.kayys.numou.security.spi.port.AuthorizationServicePort;
import tech.kayys.numou.security.spi.port.ResourceAuthorizationPort;

import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

class DefaultAuthorizationServiceTest {

    private static final String RESOURCE = "order";

    private static PolicyPort grantingPolicy() {
        return (principal, tenant) -> Uni.createFrom().item(Set.of(Permission.of(RESOURCE, "read")));
    }

    private static AccessRequest readRequest() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        return AccessRequest.of(principal, tenantId, ActionType.READ, RESOURCE);
    }

    @Test
    void shouldExposeAuthorizationThroughPublicSecuritySpi() {
        var authService = new DefaultAuthorizationService((principal, tenant) -> Uni.createFrom().item(Set.of()));
        assertInstanceOf(AuthorizationServicePort.class, authService);
    }

    @Test
    void shouldAllowWhenResourceTypeIsExplicitlyRbacOnly() {
        var authService = new DefaultAuthorizationService(
                grantingPolicy(), null, resourceType -> false);

        var decision = authService.authorize(readRequest()).await().indefinitely();

        assertEquals(Decision.ALLOW, decision.decision());
    }

    @Test
    void shouldDenyWhenRequirementPolicyIsUnavailable() {
        var authService = new DefaultAuthorizationService(grantingPolicy());

        var decision = authService.authorize(readRequest()).await().indefinitely();

        assertEquals(Decision.DENY, decision.decision());
        assertTrue(decision.reason().contains("requirement policy"));
    }

    @Test
    void shouldDenyWhenResourceAuthorizationIsRequiredButEvaluatorIsMissing() {
        var authService = new DefaultAuthorizationService(
                grantingPolicy(), null, resourceType -> true);

        var decision = authService.authorize(readRequest()).await().indefinitely();

        assertEquals(Decision.DENY, decision.decision());
        assertTrue(decision.reason().contains("no evaluator"));
    }

    @Test
    void shouldEvaluateResourcePolicyWhenRequired() {
        ResourceAuthorizationPort evaluator = request ->
                Uni.createFrom().item(AccessDecision.deny("Order is locked"));
        var authService = new DefaultAuthorizationService(
                grantingPolicy(), evaluator, resourceType -> true);

        var decision = authService.authorize(readRequest()).await().indefinitely();

        assertEquals(Decision.DENY, decision.decision());
        assertTrue(decision.reason().contains("Order is locked"));
    }

    @Test
    void shouldNotEvaluateResourcePolicyWhenRbacDenies() {
        var request = readRequest();
        PolicyPort denyingPolicy = (principal, tenant) -> Uni.createFrom().item(Set.of());
        var evaluatorCalled = new AtomicBoolean(false);
        ResourceAuthorizationPort evaluator = req -> {
            evaluatorCalled.set(true);
            return Uni.createFrom().item(AccessDecision.allow("allowed"));
        };
        var authService = new DefaultAuthorizationService(
                denyingPolicy, evaluator, resourceType -> true);

        var decision = authService.authorize(request).await().indefinitely();

        assertEquals(Decision.DENY, decision.decision());
        assertFalse(evaluatorCalled.get());
    }

    @Test
    void shouldDenyWhenPrincipalIsNotMemberOfTenant() {
        var memberTenant = TenantId.of(UUID.randomUUID());
        var foreignTenant = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", memberTenant);
        var request = AccessRequest.of(principal, foreignTenant, ActionType.READ, RESOURCE);
        var authService = new DefaultAuthorizationService(
                (p, t) -> Uni.createFrom().item(Set.of(Permission.of(RESOURCE, "read"))),
                req -> Uni.createFrom().item(AccessDecision.allow("must not run")),
                resourceType -> true);

        var decision = authService.authorize(request).await().indefinitely();

        assertEquals(Decision.DENY, decision.decision());
    }

    @Test
    void shouldFailClosedWhenRequirementPolicyFails() {
        var authService = new DefaultAuthorizationService(
                grantingPolicy(), request -> Uni.createFrom().item(AccessDecision.allow("allowed")),
                resourceType -> { throw new IllegalStateException("policy store unavailable"); });

        assertThrows(IllegalStateException.class,
                () -> authService.authorize(readRequest()).await().indefinitely());
    }

    @Test
    void shouldPropagateResourceEvaluatorFailureInsteadOfAllowing() {
        var authService = new DefaultAuthorizationService(
                grantingPolicy(),
                request -> Uni.createFrom().failure(new IllegalStateException("resource policy unavailable")),
                resourceType -> true);

        assertThrows(IllegalStateException.class,
                () -> authService.authorize(readRequest()).await().indefinitely());
    }
}
