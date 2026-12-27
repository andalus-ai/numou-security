package tech.kayys.numou.security.domain.authorization;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.domain.authentication.ServiceExecutionIdentity;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.valueobject.ActionType;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

class ServiceRegistrationTest {
    private static final Instant NOW = Instant.parse("2026-12-27T10:00:00Z");
    private static final PrincipalId PRINCIPAL = PrincipalId.generate();
    private static final UUID TENANT = UUID.randomUUID();

    private ServiceRegistration registration() {
        return new ServiceRegistration(UUID.randomUUID(), PRINCIPAL, TENANT, "invoice-exporter",
                "https://issuer.example", Set.of("finance-api"),
                Set.of(new ServiceCapabilityGrant("invoice:read", ActionType.READ, "vendor-invoice")),
                ServiceRegistrationStatus.ACTIVE, NOW, NOW, 0);
    }
    private ServiceExecutionIdentity identity() {
        return new ServiceExecutionIdentity(PRINCIPAL, TENANT, "invoice-exporter", "https://issuer.example",
                "finance-api", Set.of("invoice:read"), "token-1", NOW, NOW.plusSeconds(60));
    }

    @Test void matchesOnlyExactVerifiedRegistration() {
        assertTrue(registration().matches(identity(), NOW));
        var otherTenant = new ServiceExecutionIdentity(PRINCIPAL, UUID.randomUUID(), "invoice-exporter",
                "https://issuer.example", "finance-api", Set.of("invoice:read"), "token-1", NOW, NOW.plusSeconds(60));
        assertFalse(registration().matches(otherTenant, NOW));
    }
    @Test void grantsOnlyExactScopeActionAndResourceTuple() {
        var registration = registration();
        assertTrue(registration.allows(identity(), ActionType.READ, "vendor-invoice", NOW));
        assertFalse(registration.allows(identity(), ActionType.DELETE, "vendor-invoice", NOW));
        assertFalse(registration.allows(identity(), ActionType.READ, "ledger", NOW));
    }
    @Test void suspensionAndRevocationAreMonotonicAndVersioned() {
        var suspended = registration().suspend(NOW.plusSeconds(1));
        assertEquals(ServiceRegistrationStatus.SUSPENDED, suspended.status());
        assertEquals(1, suspended.revision());
        var resumed = suspended.resume(NOW.plusSeconds(2));
        assertEquals(ServiceRegistrationStatus.ACTIVE, resumed.status());
        assertEquals(2, resumed.revision());
        var revoked = resumed.revoke(NOW.plusSeconds(3));
        assertEquals(ServiceRegistrationStatus.REVOKED, revoked.status());
        assertEquals(3, revoked.revision());
        assertSame(revoked, revoked.revoke(NOW.plusSeconds(4)));
        assertThrows(IllegalStateException.class, () -> revoked.resume(NOW.plusSeconds(5)));
    }
    @Test void rejectsWildcardCapabilitiesAndEmptyPolicy() {
        assertThrows(IllegalArgumentException.class, () -> new ServiceCapabilityGrant("*", ActionType.READ, "vendor-invoice"));
        assertThrows(IllegalArgumentException.class, () -> new ServiceCapabilityGrant("invoice:read", ActionType.READ, "*"));
        assertThrows(IllegalArgumentException.class, () -> new ServiceRegistration(UUID.randomUUID(), PRINCIPAL, TENANT,
                "svc", "issuer", Set.of("audience"), Set.of(), ServiceRegistrationStatus.ACTIVE, NOW, NOW, 0));
    }
    @Test void rejectsTimeRegressionAndRevisionOverflow() {
        var registration = registration();
        assertThrows(IllegalArgumentException.class, () -> registration.suspend(NOW.minusSeconds(1)));
        var max = new ServiceRegistration(registration.registrationId(), PRINCIPAL, TENANT, "invoice-exporter",
                "https://issuer.example", Set.of("finance-api"), registration.capabilities(),
                ServiceRegistrationStatus.ACTIVE, NOW, NOW, Long.MAX_VALUE);
        assertThrows(ArithmeticException.class, () -> max.suspend(NOW.plusSeconds(1)));
    }
}
