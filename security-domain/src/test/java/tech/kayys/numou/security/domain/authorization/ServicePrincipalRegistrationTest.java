package tech.kayys.numou.security.domain.authorization;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authentication.ServiceExecutionIdentity;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.valueobject.ActionType;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class ServicePrincipalRegistrationTest {
    private static final Instant NOW = Instant.parse("2026-12-27T00:00:00Z");
    private final TenantId tenant = TenantId.of(UUID.randomUUID());
    private final PrincipalId principal = PrincipalId.generate();
    private final ServiceCapabilityGrant readGrant =
            new ServiceCapabilityGrant("journal.read", ActionType.READ, "accounting-journal");

    @Test
    void matchesOnlyTheExactVerifiedServiceTenantIssuerAndAudience() {
        var registration = registration();
        var identity = identity(tenant.value(), principal, "trusted-issuer", "numou-accounting");

        assertTrue(registration.matches(identity, "numou-accounting", NOW));
        assertFalse(registration.matches(identity(tenant.value(), principal, "other-issuer", "numou-accounting"),
                "numou-accounting", NOW));
        assertFalse(registration.matches(identity(tenant.value(), principal, "trusted-issuer", "other-audience"),
                "numou-accounting", NOW));
        assertFalse(registration.matches(identity(UUID.randomUUID(), principal, "trusted-issuer", "numou-accounting"),
                "numou-accounting", NOW));
        assertFalse(registration.matches(identity(tenant.value(), PrincipalId.generate(),
                "trusted-issuer", "numou-accounting"), "numou-accounting", NOW));
        assertFalse(registration.matches(identity(tenant.value(), principal,
                "trusted-issuer", "numou-accounting", "different-worker"), "numou-accounting", NOW));
    }

    @Test
    void mapsDelegatedScopeToExactActionAndResourceTypeWithoutGrantingInstances() {
        var registration = registration();
        var identity = identity(tenant.value(), principal, "trusted-issuer", "numou-accounting");

        assertTrue(registration.grants(identity, "numou-accounting", ActionType.READ,
                "accounting-journal", NOW));
        assertFalse(registration.grants(identity, "numou-accounting", ActionType.DELETE,
                "accounting-journal", NOW));
        assertFalse(registration.grants(identity, "numou-accounting", ActionType.READ,
                "accounting-ledger", NOW));
        assertFalse(registration.grants(identity(tenant.value(), principal, "trusted-issuer",
                "numou-accounting", "worker-without-read"), "numou-accounting",
                ActionType.READ, "accounting-journal", NOW));
    }

    @Test
    void suspensionAndRevocationAreMonotonicAndRevocationIsTerminal() {
        var registration = registration();
        var suspended = registration.suspend(NOW.plusSeconds(10));
        assertEquals(ServiceRegistrationStatus.SUSPENDED, suspended.status());
        assertFalse(suspended.isActiveAt(NOW.plusSeconds(10)));
        assertEquals(ServiceRegistrationStatus.ACTIVE,
                suspended.activate(NOW.plusSeconds(20)).status());

        var revoked = suspended.revoke(NOW.plusSeconds(30));
        assertEquals(ServiceRegistrationStatus.REVOKED, revoked.status());
        assertFalse(revoked.isActiveAt(NOW.plusSeconds(30)));
        assertSame(revoked, revoked.revoke(NOW.plusSeconds(40)));
        assertThrows(IllegalStateException.class, () -> revoked.activate(NOW.plusSeconds(40)));
        assertThrows(IllegalStateException.class,
                () -> revoked.grant(new ServiceCapabilityGrant("journal.delete",
                        ActionType.DELETE, "accounting-journal"), NOW.plusSeconds(40)));
    }

    @Test
    void capabilityChangesIncrementVersionAndAreIdempotent() {
        var registration = registration();
        var deleteGrant = new ServiceCapabilityGrant("journal.delete", ActionType.DELETE, "accounting-journal");
        var granted = registration.grant(deleteGrant, NOW.plusSeconds(1));

        assertEquals(1, granted.version());
        assertTrue(granted.capabilities().contains(deleteGrant));
        assertSame(granted, granted.grant(deleteGrant, NOW.plusSeconds(2)));

        var removed = granted.removeGrant(deleteGrant, NOW.plusSeconds(3));
        assertEquals(2, removed.version());
        assertFalse(removed.capabilities().contains(deleteGrant));
        assertSame(removed, removed.removeGrant(deleteGrant, NOW.plusSeconds(4)));
    }

    @Test
    void expiredRegistrationCannotBeReactivatedAndCannotBeCreatedAlreadyExpired() {
        var expiring = ServicePrincipalRegistration.register(tenant, principal, "accounting-worker",
                "trusted-issuer", Set.of("numou-accounting"), Set.of(readGrant),
                NOW.minusSeconds(60), NOW.plusSeconds(10), NOW.minusSeconds(60));
        var suspended = expiring.suspend(NOW);
        assertThrows(IllegalStateException.class, () -> suspended.activate(NOW.plusSeconds(10)));
        assertFalse(expiring.isActiveAt(NOW.plusSeconds(10)));
        assertThrows(IllegalArgumentException.class, () -> ServicePrincipalRegistration.register(
                tenant, principal, "worker", "issuer", Set.of("audience"), Set.of(readGrant),
                NOW.minusSeconds(60), NOW.minusSeconds(30), NOW));
    }

    @Test
    void rejectsInvalidRegistrationAndGrantDefinitions() {
        assertThrows(IllegalArgumentException.class, () -> new ServiceCapabilityGrant(
                "journal.read", ActionType.READ, "Accounting-Journal"));
        assertThrows(IllegalArgumentException.class, () -> ServicePrincipalRegistration.register(
                tenant, principal, "worker", "issuer", Set.of(), Set.of(readGrant),
                NOW, null, NOW));
        assertThrows(IllegalArgumentException.class, () -> ServicePrincipalRegistration.register(
                tenant, principal, "worker", "issuer", Set.of("audience"),
                Set.of(readGrant), NOW, NOW, NOW));
    }

    private ServicePrincipalRegistration registration() {
        return ServicePrincipalRegistration.register(tenant, principal, "accounting-worker",
                "trusted-issuer", Set.of("numou-accounting"), Set.of(readGrant),
                NOW.minusSeconds(60), NOW.plusSeconds(3600), NOW.minusSeconds(60));
    }

    private ServiceExecutionIdentity identity(UUID tenantId, PrincipalId principalId,
            String issuer, String audience) {
        return identity(tenantId, principalId, issuer, audience, "accounting-worker");
    }

    private ServiceExecutionIdentity identity(UUID tenantId, PrincipalId principalId,
            String issuer, String audience, String serviceName) {
        return new ServiceExecutionIdentity(principalId, tenantId, serviceName, issuer, audience,
                Set.of("journal.read", "journal.post"), "token-123",
                NOW.minusSeconds(30), NOW.plusSeconds(60));
    }
}
