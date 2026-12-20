package tech.kayys.numou.security.domain.authorization;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class PrincipalTest {

    @Test
    void shouldCreateHumanPrincipalWithTenantIds() {
        var pId = PrincipalId.of(UUID.randomUUID());
        var t1 = TenantId.of(UUID.randomUUID());
        var t2 = TenantId.of(UUID.randomUUID());

        var principal = new Principal(pId, "john.doe", Set.of(t1, t2));

        assertEquals("john.doe", principal.handle());
        assertEquals(PrincipalKind.HUMAN, principal.kind());
        assertEquals(2, principal.tenantIds().size());
        assertTrue(principal.isMemberOf(t1));
        assertTrue(principal.isMemberOf(t2));
        assertFalse(principal.isMemberOf(TenantId.of(UUID.randomUUID())));
        assertFalse(principal.isPlatformPrincipal());
    }

    @Test
    void shouldSupportUuidBackwardsCompatibility() {
        var pId = PrincipalId.of(UUID.randomUUID());
        var uuid = UUID.randomUUID();

        var principal = Principal.of(pId, "admin", uuid);

        assertTrue(principal.isMemberOf(uuid));
        assertTrue(principal.isMemberOf(TenantId.of(uuid)));
        assertFalse(principal.isPlatformPrincipal());
    }

    @Test
    void emptyMembershipDoesNotImplyPlatformAuthority() {
        var principal = new Principal(PrincipalId.of(UUID.randomUUID()), "unassigned-user", Set.of());

        assertEquals(PrincipalKind.HUMAN, principal.kind());
        assertFalse(principal.isPlatformPrincipal());
        assertFalse(principal.isMemberOf(TenantId.of(UUID.randomUUID())));
    }

    @Test
    void platformPrincipalMustBeExplicitlyMarked() {
        var principal = Principal.platform(PrincipalId.of(UUID.randomUUID()), "platform-operator");

        assertEquals(PrincipalKind.PLATFORM, principal.kind());
        assertTrue(principal.isPlatformPrincipal());
        assertFalse(principal.isMemberOf(TenantId.of(UUID.randomUUID())));
    }

    @Test
    void servicePrincipalCannotCarryHumanTenantMemberships() {
        assertThrows(IllegalArgumentException.class, () -> new Principal(
                PrincipalId.of(UUID.randomUUID()), "worker", Set.of(TenantId.of(UUID.randomUUID())),
                PrincipalKind.SERVICE));
    }
}
