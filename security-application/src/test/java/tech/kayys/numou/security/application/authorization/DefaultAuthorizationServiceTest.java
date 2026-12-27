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
import tech.kayys.numou.security.spi.port.ResourceAuthorizationRequirementPort;
import tech.kayys.numou.security.spi.authorization.ResourceTypeDefinition;

import java.util.List;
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
                grantingPolicy(), null, (ResourceAuthorizationRequirementPort) resourceType -> false);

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
                grantingPolicy(), null, (ResourceAuthorizationRequirementPort) resourceType -> true);

        var decision = authService.authorize(readRequest()).await().indefinitely();

        assertEquals(Decision.DENY, decision.decision());
        assertTrue(decision.reason().contains("no evaluator"));
    }

    @Test
    void shouldRequireResourcePolicyForConcreteInstanceEvenWhenRbacAllows() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var request = new AccessRequest(principal, tenantId, ActionType.READ, "accounting-ledger", "ledger-42", "");

        PolicyPort policyPort = (p, t) -> Uni.createFrom().item(Set.of(Permission.of("accounting-ledger", "read")));
        var authService = new DefaultAuthorizationService(policyPort);

        var decision = authService.authorize(request).await().indefinitely();

        assertEquals(Decision.DENY, decision.decision());
        assertTrue(decision.reason().contains("Resource-level authorization is required"));
    }

    @Test
    void shouldAllowInstanceOnlyWhenResourcePolicyAllows() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var request = new AccessRequest(principal, tenantId, ActionType.READ, "accounting-ledger", "ledger-42", "");

        PolicyPort policyPort = (p, t) -> Uni.createFrom().item(Set.of(Permission.of("accounting-ledger", "read")));
        ResourceAuthorizationPort resourcePolicy = req -> {
            assertEquals("ledger-42", req.resourceId());
            return Uni.createFrom().item(AccessDecision.allow("Principal is assigned to this ledger"));
        };
        var authService = new DefaultAuthorizationService(policyPort, resourcePolicy);

        var decision = authService.authorize(request).await().indefinitely();

        assertEquals(Decision.ALLOW, decision.decision());
    }

    @Test
    void shouldDenyInstanceWhenResourcePolicyDenies() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var request = new AccessRequest(principal, tenantId, ActionType.READ, "accounting-ledger", "ledger-42", "");

        PolicyPort policyPort = (p, t) -> Uni.createFrom().item(Set.of(Permission.of("accounting-ledger", "read")));
        ResourceAuthorizationPort resourcePolicy = req -> Uni.createFrom().item(AccessDecision.deny("Ledger assignment missing"));
        var authService = new DefaultAuthorizationService(policyPort, resourcePolicy);

        var decision = authService.authorize(request).await().indefinitely();

        assertEquals(Decision.DENY, decision.decision());
        assertTrue(decision.reason().contains("Ledger assignment missing"));
    }

    @Test
    void shouldEvaluateAbacWhenRbacAllows() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var request = AccessRequest.of(principal, tenantId, ActionType.READ, "order");
        ResourceAuthorizationPort evaluator = req ->
                Uni.createFrom().item(AccessDecision.allow("ABAC policy allowed collection access"));
        var authService = new DefaultAuthorizationService(
                grantingPolicy(), evaluator, (ResourceAuthorizationRequirementPort) resourceType -> false);

        var decision = authService.authorize(request).await().indefinitely();

        assertEquals(Decision.ALLOW, decision.decision());
        assertTrue(decision.reason().contains("ABAC policy allowed"));
    }

    @Test
    void shouldEvaluateResourcePolicyWhenRequired() {
        ResourceAuthorizationPort evaluator = request ->
                Uni.createFrom().item(AccessDecision.deny("Order is locked"));
        var authService = new DefaultAuthorizationService(
                grantingPolicy(), evaluator, (ResourceAuthorizationRequirementPort) resourceType -> true);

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
                denyingPolicy, evaluator, (ResourceAuthorizationRequirementPort) resourceType -> true);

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
                (ResourceAuthorizationRequirementPort) resourceType -> true);

        var decision = authService.authorize(request).await().indefinitely();

        assertEquals(Decision.DENY, decision.decision());
    }

    @Test
    void shouldFailClosedWhenRequirementPolicyFails() {
        var authService = new DefaultAuthorizationService(
                grantingPolicy(), request -> Uni.createFrom().item(AccessDecision.allow("allowed")),
                (ResourceAuthorizationRequirementPort) resourceType -> { throw new IllegalStateException("policy store unavailable"); });

        assertThrows(IllegalStateException.class,
                () -> authService.authorize(readRequest()).await().indefinitely());
    }

    @Test
    void shouldPropagateResourceEvaluatorFailureInsteadOfAllowing() {
        var authService = new DefaultAuthorizationService(
                grantingPolicy(),
                request -> Uni.createFrom().failure(new IllegalStateException("resource policy unavailable")),
                (ResourceAuthorizationRequirementPort) resourceType -> true);

        assertThrows(IllegalStateException.class,
                () -> authService.authorize(readRequest()).await().indefinitely());
    }

    @Test
    void registeredResourceTypeRequiresScopePolicyForCollectionAccess() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var request = AccessRequest.of(principal, tenantId, ActionType.READ, "accounting-ledger");
        PolicyPort policyPort = (p, t) -> Uni.createFrom().item(Set.of(Permission.of("accounting-ledger", "read")));
        var registry = new ResourceTypeRegistry(List.of(
                () -> List.of(new ResourceTypeDefinition("accounting-ledger", "finance", true))));
        var service = DefaultAuthorizationService.withResourceTypeRegistry(policyPort, null, registry);

        var decision = service.authorize(request).await().indefinitely();

        assertEquals(Decision.DENY, decision.decision());
        assertTrue(decision.reason().contains("collection access"));
    }

    @Test
    void registeredResourceTypeCollectionIsAllowedOnlyByResourcePolicy() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var request = AccessRequest.of(principal, tenantId, ActionType.READ, "accounting-ledger");
        PolicyPort policyPort = (p, t) -> Uni.createFrom().item(Set.of(Permission.of("accounting-ledger", "read")));
        var registry = new ResourceTypeRegistry(List.of(
                () -> List.of(new ResourceTypeDefinition("accounting-ledger", "finance", true))));
        ResourceAuthorizationPort resourcePolicy = req -> {
            assertEquals("", req.resourceId());
            return Uni.createFrom().item(AccessDecision.allow("Authorized ledger collection scope"));
        };
        var service = DefaultAuthorizationService.withResourceTypeRegistry(policyPort, resourcePolicy, registry);

        var decision = service.authorize(request).await().indefinitely();

        assertEquals(Decision.ALLOW, decision.decision());
    }

    @Test
    void unregisteredCollectionRetainsTypeLevelRbacCompatibility() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var request = AccessRequest.of(principal, tenantId, ActionType.READ, "legacy-order");
        PolicyPort policyPort = (p, t) -> Uni.createFrom().item(Set.of(Permission.of("legacy-order", "read")));
        var registry = new ResourceTypeRegistry(List.of());

        var decision = DefaultAuthorizationService.withResourceTypeRegistry(policyPort, null, registry)
                .authorize(request).await().indefinitely();

        assertEquals(Decision.ALLOW, decision.decision());
    }

}
