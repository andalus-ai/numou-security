package tech.kayys.numou.security.adapter;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.application.authz.RolePermissionMatrix;
import tech.kayys.numou.security.application.context.SecurityContext;
import tech.kayys.numou.security.domain.authorization.Permission;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.valueobject.ActionType;

import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class RequestPolicyPortAdapterTest {

    @Test
    void resolvesOnlyRolesFromTheMatchingVerifiedRequestContext() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var current = new CurrentSecurity();
        current.set(new SecurityContext(principal, tenantId.value(), Set.of("order-reader"), "127.0.0.1"));
        var matrix = RolePermissionMatrix.builder()
                .grant("order-reader", ActionType.READ, "Order")
                .build();

        var permissions = new RequestPolicyPortAdapter(current, matrix)
                .permissionsFor(principal, tenantId)
                .await().indefinitely();

        assertEquals(Set.of(Permission.of(ActionType.READ, "Order")), permissions);
    }

    @Test
    void rejectsPrincipalMismatchInsteadOfUsingAnotherActorsRoles() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var verifiedPrincipal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var requestedPrincipal = Principal.of(PrincipalId.of(UUID.randomUUID()), "mallory", tenantId);
        var current = new CurrentSecurity();
        current.set(new SecurityContext(verifiedPrincipal, tenantId.value(), Set.of("admin"), ""));
        var adapter = new RequestPolicyPortAdapter(current, RolePermissionMatrix.builder()
                .grant("admin", ActionType.DELETE, "Ledger")
                .build());

        assertThrows(SecurityException.class,
                () -> adapter.permissionsFor(requestedPrincipal, tenantId).await().indefinitely());
    }

    @Test
    void rejectsTenantMismatchInsteadOfReusingAnotherTenantsRoles() {
        var verifiedTenant = TenantId.of(UUID.randomUUID());
        var requestedTenant = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", verifiedTenant);
        var current = new CurrentSecurity();
        current.set(new SecurityContext(principal, verifiedTenant.value(), Set.of("admin"), ""));
        var adapter = new RequestPolicyPortAdapter(current, RolePermissionMatrix.builder()
                .grant("admin", ActionType.DELETE, "Ledger")
                .build());

        assertThrows(SecurityException.class,
                () -> adapter.permissionsFor(principal, requestedTenant).await().indefinitely());
    }

    @Test
    void failsClosedWhenNoVerifiedRequestContextExists() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var adapter = new RequestPolicyPortAdapter(new CurrentSecurity(), RolePermissionMatrix.builder().build());

        assertThrows(IllegalStateException.class,
                () -> adapter.permissionsFor(principal, tenantId).await().indefinitely());
    }

    @Test
    void unknownRolesResolveToNoPermissions() {
        var tenantId = TenantId.of(UUID.randomUUID());
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "alice", tenantId);
        var current = new CurrentSecurity();
        current.set(new SecurityContext(principal, tenantId.value(), Set.of("unmapped-role"), ""));
        var adapter = new RequestPolicyPortAdapter(current, RolePermissionMatrix.builder()
                .grant("known-role", ActionType.READ, "Order")
                .build());

        assertTrue(adapter.permissionsFor(principal, tenantId).await().indefinitely().isEmpty());
    }
}
