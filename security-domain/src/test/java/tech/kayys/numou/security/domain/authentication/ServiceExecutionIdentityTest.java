package tech.kayys.numou.security.domain.authentication;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class ServiceExecutionIdentityTest {

    @Test
    void permitsOnlyMatchingTenantAudienceScopeAndValidityWindow() {
        var tenant = UUID.randomUUID();
        var now = Instant.parse("2026-12-20T00:00:00Z");
        var identity = identity(tenant, now.minusSeconds(30), now.plusSeconds(60));

        assertTrue(identity.permits(tenant, "numou-accounting", "journal.post", now));
        assertFalse(identity.permits(UUID.randomUUID(), "numou-accounting", "journal.post", now));
        assertFalse(identity.permits(tenant, "numou-commerce", "journal.post", now));
        assertFalse(identity.permits(tenant, "numou-accounting", "ledger.admin", now));
        assertFalse(identity.permits(tenant, "numou-accounting", "journal.post", now.plusSeconds(60)));
        assertFalse(identity.permits(tenant, "numou-accounting", "journal.post", now.minusSeconds(31)));
    }

    @Test
    void rejectsInvalidValidityIntervalAndUnboundedClaims() {
        var now = Instant.parse("2026-12-20T00:00:00Z");
        assertThrows(IllegalArgumentException.class,
                () -> identity(UUID.randomUUID(), now, now));
        assertThrows(IllegalArgumentException.class,
                () -> new ServiceExecutionIdentity(PrincipalId.generate(), UUID.randomUUID(),
                        "worker", "issuer", "audience", Set.of(), "jti", now, now.plusSeconds(30)));
    }

    @Test
    void credentialNeverLeaksOpaqueValueInToString() {
        var credential = new ServiceExecutionCredential("opaque-workload-token");
        assertEquals("ServiceExecutionCredential[REDACTED]", credential.toString());
        assertEquals("opaque-workload-token", credential.valueForVerification());
        assertThrows(IllegalArgumentException.class, () -> new ServiceExecutionCredential("bad\ncredential"));
    }

    private ServiceExecutionIdentity identity(UUID tenant, Instant issuedAt, Instant expiresAt) {
        return new ServiceExecutionIdentity(
                PrincipalId.generate(), tenant, "accounting-reconciliation",
                "https://identity.internal", "numou-accounting",
                Set.of("journal.read", "journal.post"), "token-123", issuedAt, expiresAt);
    }
}
