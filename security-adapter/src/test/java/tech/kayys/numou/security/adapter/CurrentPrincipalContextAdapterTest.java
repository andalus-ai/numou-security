package tech.kayys.numou.security.adapter;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.application.context.SecurityContext;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class CurrentPrincipalContextAdapterTest {

    @Test
    void returnsEmptyWhenRequestHasNoVerifiedSecurityContext() {
        var adapter = new CurrentPrincipalContextAdapter(new CurrentSecurity());

        assertTrue(adapter.current().isEmpty());
        assertThrows(IllegalStateException.class, adapter::require);
    }

    @Test
    void exposesOnlyPrincipalAndTenantFromVerifiedRequestContext() {
        UUID principalUuid = UUID.randomUUID();
        UUID tenantUuid = UUID.randomUUID();
        Principal principal = Principal.of(PrincipalId.of(principalUuid), "service-account", tenantUuid);
        CurrentSecurity currentSecurity = new CurrentSecurity();
        currentSecurity.set(new SecurityContext(principal, tenantUuid, Set.of("finance-reader"), ""));

        var result = new CurrentPrincipalContextAdapter(currentSecurity).require();

        assertEquals(principal, result.principal());
        assertEquals(tenantUuid, result.tenantId().value());
        assertTrue(result.principal().isMemberOf(tenantUuid));
    }
}
