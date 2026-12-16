package tech.kayys.numou.security.adapter;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class JwtClaimValuesTest {

    @Test
    void requiresNonBlankSubject() {
        assertEquals("subject-1", JwtClaimValues.requiredSubject("subject-1"));
        assertThrows(IllegalArgumentException.class, () -> JwtClaimValues.requiredSubject(null));
        assertThrows(IllegalArgumentException.class, () -> JwtClaimValues.requiredSubject("  "));
    }

    @Test
    void distinguishesAbsentUuidClaimFromMalformedClaim() {
        assertNull(JwtClaimValues.optionalUuid(null, "tenant_id"));
        UUID tenant = UUID.randomUUID();
        assertEquals(tenant, JwtClaimValues.optionalUuid(tenant.toString(), "tenant_id"));
        assertThrows(IllegalArgumentException.class,
                () -> JwtClaimValues.optionalUuid("not-a-uuid", "tenant_id"));
    }

    @Test
    void parsesTenantMembershipsWithoutSilentlyDroppingInvalidEntries() {
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();
        assertEquals(java.util.Set.of(first, second),
                JwtClaimValues.tenantMemberships(List.of(first.toString(), second.toString()), "tenants"));
        assertEquals(java.util.Set.of(), JwtClaimValues.tenantMemberships(null, "tenants"));
        assertThrows(IllegalArgumentException.class,
                () -> JwtClaimValues.tenantMemberships("tenant-id", "tenants"));
        assertThrows(IllegalArgumentException.class,
                () -> JwtClaimValues.tenantMemberships(List.of(first.toString(), "bad"), "tenants"));
    }
}
