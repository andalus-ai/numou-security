package tech.kayys.numou.security.application.context;

import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.domain.authentication.ServiceExecutionCredential;
import tech.kayys.numou.security.domain.authentication.ServiceExecutionIdentity;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.spi.port.ServiceExecutionIdentityVerifierPort;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class ServiceExecutionIdentityServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-20T00:00:00Z");

    @Test
    void verifiesCredentialAndRequiresExactDelegatedScope() {
        var tenant = UUID.randomUUID();
        var identity = identity(tenant, "numou-accounting", Set.of("journal.post"));
        ServiceExecutionIdentityVerifierPort verifier = (credential, expectedTenant, audience) ->
                Uni.createFrom().item(identity);
        var service = new ServiceExecutionIdentityService(
                verifier, Clock.fixed(NOW, ZoneOffset.UTC));

        var result = service.verifyAndRequireScope(
                new ServiceExecutionCredential("opaque"), tenant, "numou-accounting", "journal.post")
                .await().indefinitely();

        assertEquals(identity, result);
    }

    @Test
    void rejectsVerifierResultForWrongTenantAudienceOrScope() {
        var tenant = UUID.randomUUID();
        var identity = identity(tenant, "numou-accounting", Set.of("journal.read"));
        ServiceExecutionIdentityVerifierPort verifier = (credential, expectedTenant, audience) ->
                Uni.createFrom().item(identity);
        var service = new ServiceExecutionIdentityService(
                verifier, Clock.fixed(NOW, ZoneOffset.UTC));

        assertThrows(ServiceExecutionIdentityRejectedException.class,
                () -> service.verifyAndRequireScope(new ServiceExecutionCredential("opaque"),
                        UUID.randomUUID(), "numou-accounting", "journal.read").await().indefinitely());
        assertThrows(ServiceExecutionIdentityRejectedException.class,
                () -> service.verifyAndRequireScope(new ServiceExecutionCredential("opaque"),
                        tenant, "numou-commerce", "journal.read").await().indefinitely());
        assertThrows(ServiceExecutionIdentityRejectedException.class,
                () -> service.verifyAndRequireScope(new ServiceExecutionCredential("opaque"),
                        tenant, "numou-accounting", "journal.post").await().indefinitely());
    }

    @Test
    void rejectsExpiredIdentityEvenIfVerifierReturnsIt() {
        var tenant = UUID.randomUUID();
        var identity = identity(tenant, "numou-accounting", Set.of("journal.post"),
                NOW.minusSeconds(120), NOW.minusSeconds(1));
        ServiceExecutionIdentityVerifierPort verifier = (credential, expectedTenant, audience) ->
                Uni.createFrom().item(identity);
        var service = new ServiceExecutionIdentityService(
                verifier, Clock.fixed(NOW, ZoneOffset.UTC));

        assertThrows(ServiceExecutionIdentityRejectedException.class,
                () -> service.verifyAndRequireScope(new ServiceExecutionCredential("opaque"),
                        tenant, "numou-accounting", "journal.post").await().indefinitely());
    }

    private ServiceExecutionIdentity identity(UUID tenant, String audience, Set<String> scopes) {
        return identity(tenant, audience, scopes, NOW.minusSeconds(30), NOW.plusSeconds(60));
    }

    private ServiceExecutionIdentity identity(
            UUID tenant, String audience, Set<String> scopes, Instant issuedAt, Instant expiresAt) {
        return new ServiceExecutionIdentity(PrincipalId.generate(), tenant, "accounting-reconciliation",
                "https://identity.internal", audience, scopes, "token-123", issuedAt, expiresAt);
    }
}
