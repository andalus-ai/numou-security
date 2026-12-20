package tech.kayys.numou.security.application.context;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class TenantGuardTest {

    @Test
    void humanTokenTenantMustBeInVerifiedMemberships() {
        var tenant = UUID.randomUUID();
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "human", tenant);

        assertInstanceOf(TenantResolution.Resolved.class, TenantGuard.resolve(principal, tenant, null));
        assertInstanceOf(TenantResolution.Rejected.class,
                TenantGuard.resolve(principal, UUID.randomUUID(), null));
    }

    @Test
    void emptyMembershipHumanCannotUseTokenTenantAsPlatformBypass() {
        var principal = new Principal(PrincipalId.of(UUID.randomUUID()), "unassigned-human", Set.of());

        var result = TenantGuard.resolve(principal, UUID.randomUUID(), null);

        assertInstanceOf(TenantResolution.Rejected.class, result);
    }

    @Test
    void servicePrincipalCannotUseInteractiveTenantResolutionEvenWithTenantClaim() {
        var principal = Principal.service(PrincipalId.of(UUID.randomUUID()), "ledger-worker");

        var result = TenantGuard.resolve(principal, UUID.randomUUID(), null);

        assertInstanceOf(TenantResolution.Rejected.class, result);
        assertTrue(((TenantResolution.Rejected) result).reason().contains("workload execution"));
    }

    @Test
    void platformPrincipalRequiresTokenTenantClaimAndMatchingHeader() {
        var principal = Principal.platform(PrincipalId.of(UUID.randomUUID()), "platform-operator");
        var tenant = UUID.randomUUID();

        assertInstanceOf(TenantResolution.Resolved.class, TenantGuard.resolve(principal, tenant, tenant.toString()));
        assertInstanceOf(TenantResolution.Rejected.class, TenantGuard.resolve(principal, null, tenant.toString()));
        assertInstanceOf(TenantResolution.Rejected.class,
                TenantGuard.resolve(principal, tenant, UUID.randomUUID().toString()));
    }

    @Test
    void humanMaySelectOnlyAnExistingMembershipWithHeader() {
        var tenant = TenantId.of(UUID.randomUUID());
        var principal = new Principal(PrincipalId.of(UUID.randomUUID()), "human", Set.of(tenant));

        assertInstanceOf(TenantResolution.Resolved.class,
                TenantGuard.resolve(principal, null, tenant.value().toString()));
        assertInstanceOf(TenantResolution.Rejected.class,
                TenantGuard.resolve(principal, null, UUID.randomUUID().toString()));
    }

    @Test
    void malformedTenantHeaderIsRejected() {
        var tenant = UUID.randomUUID();
        var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), "human", tenant);

        assertInstanceOf(TenantResolution.Rejected.class, TenantGuard.resolve(principal, tenant, "not-a-uuid"));
    }
}
