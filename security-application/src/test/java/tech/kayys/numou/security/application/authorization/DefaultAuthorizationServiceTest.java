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
import tech.kayys.numou.security.spi.authorization.ResourceTypeDefinition;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

class DefaultAuthorizationServiceTest {

    @Test
    void shouldExposeAuthorizationThroughPublicSecuritySpi() {
        PolicyPort policyPort = (principal, tenant) -> Uni.createFrom().item(Set.of());
        var authService = new DefaultAuthorizationService(policyPort);

        assertInstanceOf(AuthorizationServicePort.class, authService);
    }

    @Test
    void shouldAllowWhenPrincipalHasPermission() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var request = AccessRequest.of(principal, tenantId, ActionType.READ, "order");

        PolicyPort policyPort = (p, t) -> Uni.createFrom().item(Set.of(Permission.of("order", "read")));
        var authService = new DefaultAuthorizationService(policyPort);

        var decision = authService.authorize(request).await().indefinitely();

        assertEquals(Decision.ALLOW, decision.decision());
    }

    @Test
    void shouldDenyWhenPrincipalLacksPermission() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var request = AccessRequest.of(principal, tenantId, ActionType.DELETE, "order");

        PolicyPort policyPort = (p, t) -> Uni.createFrom().item(Set.of(Permission.of("order", "read")));
        var authService = new DefaultAuthorizationService(policyPort);

        var decision = authService.authorize(request).await().indefinitely();

        assertEquals(Decision.DENY, decision.decision());
    }

    @Test
    void shouldDenyWhenPrincipalIsNotMemberOfTenant() {
        var memberTenant = TenantId.of(UUID.randomUUID());
        var foreignTenant = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", memberTenant);
        var request = AccessRequest.of(principal, foreignTenant, ActionType.READ, "order");

        PolicyPort policyPort = (p, t) -> Uni.createFrom().item(Set.of(Permission.of("order", "read")));
        var authService = new DefaultAuthorizationService(policyPort);

        var decision = authService.authorize(request).await().indefinitely();

        assertEquals(Decision.DENY, decision.decision());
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

        PolicyPort policyPort = (p, t) -> Uni.createFrom().item(Set.of(Permission.of("order", "read")));
        ResourceAuthorizationPort abacPort = req -> Uni.createFrom().item(AccessDecision.deny("Order is locked"));

        var authService = new DefaultAuthorizationService(policyPort, abacPort);

        var decision = authService.authorize(request).await().indefinitely();

        assertEquals(Decision.DENY, decision.decision());
        assertTrue(decision.reason().contains("Order is locked"));
    }

    @Test
    void shouldNotEvaluateAbacWhenRbacDenies() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var request = AccessRequest.of(principal, tenantId, ActionType.DELETE, "order");

        PolicyPort policyPort = (p, t) -> Uni.createFrom().item(Set.of(Permission.of("order", "read")));
        var abacCalled = new AtomicBoolean(false);
        ResourceAuthorizationPort abacPort = req -> {
            abacCalled.set(true);
            return Uni.createFrom().item(AccessDecision.allow("allowed"));
        };

        var authService = new DefaultAuthorizationService(policyPort, abacPort);

        var decision = authService.authorize(request).await().indefinitely();

        assertEquals(Decision.DENY, decision.decision());
        assertFalse(abacCalled.get());
    }

    @Test
    void registeredResourceTypeRequiresScopePolicyForCollectionAccess() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var request = AccessRequest.of(principal, tenantId, ActionType.READ, "accounting-ledger");
        PolicyPort policyPort = (p, t) -> Uni.createFrom().item(Set.of(Permission.of("accounting-ledger", "read")));
        var registry = new ResourceTypeRegistry(List.of(
                () -> List.of(new ResourceTypeDefinition("accounting-ledger", "finance", true))));
        var service = new DefaultAuthorizationService(policyPort, (ResourceAuthorizationPort) null, registry);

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
        var service = new DefaultAuthorizationService(policyPort, resourcePolicy, registry);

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

        var decision = new DefaultAuthorizationService(policyPort, (ResourceAuthorizationPort) null, registry)
                .authorize(request).await().indefinitely();

        assertEquals(Decision.ALLOW, decision.decision());
    }

}
