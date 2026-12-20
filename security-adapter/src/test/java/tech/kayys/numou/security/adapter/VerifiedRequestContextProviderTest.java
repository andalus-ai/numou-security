package tech.kayys.numou.security.adapter;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.application.context.ExecutionContextProvider;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.application.authz.RolePermissionMatrix;
import tech.kayys.numou.security.application.context.SecurityContext;
import tech.kayys.numou.security.domain.authorization.Permission;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class VerifiedRequestContextProviderTest {

    @Test
    void securityContextProviderMapsOnlyVerifiedRequestIdentityAndRoleGrants() {
        var tenant = TenantId.generate();
        var principal = Principal.of(PrincipalId.generate(), "member", tenant);
        var current = new CurrentSecurity();
        current.set(new SecurityContext(principal, tenant.value(), Set.of("social-graph-member"), "127.0.0.1"));

        var provider = new CurrentRequestSecurityContextProvider(
                current,
                RolePermissionMatrix.restaurantDefaults().merge(RolePermissionMatrix.socialGraphDefaults()));

        var context = provider.require();
        assertEquals(tenant, context.tenantId());
        assertTrue(context.authenticated());
        assertTrue(context.tenantMember());
        assertTrue(context.hasPermission(Permission.of("social-graph", "create")));
    }

    @Test
    void securityContextProviderReturnsEmptyOutsideVerifiedRequest() {
        var provider = new CurrentRequestSecurityContextProvider(
                new CurrentSecurity(), RolePermissionMatrix.socialGraphDefaults());

        assertTrue(provider.current().isEmpty());
        assertThrows(IllegalStateException.class, provider::require);
    }

    @Test
    void foundationExecutionContextUsesVerifiedTenantAndStablePrincipalIdAsActor() {
        var tenant = TenantId.generate();
        var principal = Principal.of(PrincipalId.generate(), "member", tenant);
        var current = new CurrentSecurity();
        current.set(new SecurityContext(principal, tenant.value(), Set.of("member"), "127.0.0.1"));

        ExecutionContextProvider provider = new VerifiedExecutionContextProvider(current);
        var execution = provider.current();

        assertEquals(tenant, execution.requireTenant());
        assertEquals(principal.id().toString(), execution.actorId().value());
    }

    @Test
    void foundationExecutionContextFailsClosedOutsideVerifiedRequest() {
        ExecutionContextProvider provider = new VerifiedExecutionContextProvider(new CurrentSecurity());

        assertThrows(IllegalStateException.class, provider::current);
    }
}
