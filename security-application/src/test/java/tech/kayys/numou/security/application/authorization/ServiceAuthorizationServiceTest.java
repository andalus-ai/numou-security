package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.application.context.ServiceExecutionIdentityService;
import tech.kayys.numou.security.application.context.ServiceExecutionIdentityRejectedException;
import tech.kayys.numou.security.domain.authentication.ServiceExecutionCredential;
import tech.kayys.numou.security.domain.authentication.ServiceExecutionIdentity;
import tech.kayys.numou.security.domain.authorization.AccessDecision;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.valueobject.ActionType;
import tech.kayys.numou.security.spi.port.ServiceAuthorizationPolicyPort;
import tech.kayys.numou.security.spi.port.ServiceExecutionIdentityVerifierPort;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

class ServiceAuthorizationServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-26T00:00:00Z");

    @Test
    void verifiesWorkloadBeforeEvaluatingActionAndResourcePolicy() {
        var tenant = UUID.randomUUID();
        var identity = identity(tenant, "numou-accounting");
        ServiceExecutionIdentityVerifierPort verifier = (credential, expectedTenant, expectedAudience) -> {
            assertEquals("opaque-token", credential.valueForVerification());
            assertEquals(tenant, expectedTenant);
            assertEquals("numou-accounting", expectedAudience);
            return Uni.createFrom().item(identity);
        };
        var identityService = new ServiceExecutionIdentityService(verifier, Clock.fixed(NOW, ZoneOffset.UTC));
        ServiceAuthorizationPolicyPort policy = request -> {
            assertEquals(identity, request.identity());
            assertEquals(ActionType.PERFORM, request.action());
            assertEquals("accounting-journal", request.resourceType());
            assertEquals("journal-123", request.resourceId());
            return Uni.createFrom().item(AccessDecision.allow("service policy allowed journal posting"));
        };
        var service = new ServiceAuthorizationService(identityService, policy);

        var decision = service.authorize(new ServiceExecutionCredential("opaque-token"), tenant,
                "numou-accounting", ActionType.PERFORM, "accounting-journal", "journal-123")
                .await().indefinitely();

        assertTrue(decision.allowed());
    }

    @Test
    void rejectsWrongTenantOrAudienceBeforePolicyEvaluation() {
        var tenant = UUID.randomUUID();
        var identity = identity(tenant, "numou-accounting");
        ServiceExecutionIdentityVerifierPort verifier = (credential, expectedTenant, expectedAudience) ->
                Uni.createFrom().item(identity);
        var identityService = new ServiceExecutionIdentityService(verifier, Clock.fixed(NOW, ZoneOffset.UTC));
        var policyCalled = new AtomicBoolean(false);
        ServiceAuthorizationPolicyPort policy = request -> {
            policyCalled.set(true);
            return Uni.createFrom().item(AccessDecision.allow("must not run"));
        };
        var service = new ServiceAuthorizationService(identityService, policy);

        assertThrows(ServiceExecutionIdentityRejectedException.class,
                () -> service.authorize(new ServiceExecutionCredential("opaque"), UUID.randomUUID(),
                        "numou-accounting", ActionType.READ, "ledger", "ledger-1")
                        .await().indefinitely());
        assertThrows(ServiceExecutionIdentityRejectedException.class,
                () -> service.authorize(new ServiceExecutionCredential("opaque"), tenant,
                        "numou-commerce", ActionType.READ, "ledger", "ledger-1")
                        .await().indefinitely());
        assertFalse(policyCalled.get());
    }

    @Test
    void propagatesPolicyDenialAndNeverConvertsItToAllow() {
        var tenant = UUID.randomUUID();
        var identity = identity(tenant, "numou-accounting");
        ServiceExecutionIdentityVerifierPort verifier = (credential, expectedTenant, expectedAudience) ->
                Uni.createFrom().item(identity);
        var identityService = new ServiceExecutionIdentityService(verifier, Clock.fixed(NOW, ZoneOffset.UTC));
        ServiceAuthorizationPolicyPort policy = request ->
                Uni.createFrom().item(AccessDecision.deny("service lacks ledger.post for this ledger"));
        var service = new ServiceAuthorizationService(identityService, policy);

        var decision = service.authorize(new ServiceExecutionCredential("opaque"), tenant,
                "numou-accounting", ActionType.PERFORM, "accounting-ledger", "ledger-1")
                .await().indefinitely();

        assertFalse(decision.allowed());
        assertTrue(decision.reason().contains("lacks ledger.post"));
    }

    @Test
    void verifierFailurePreventsPolicyEvaluation() {
        ServiceExecutionIdentityVerifierPort verifier = (credential, tenant, audience) ->
                Uni.createFrom().failure(new SecurityException("credential rejected"));
        var identityService = new ServiceExecutionIdentityService(verifier, Clock.fixed(NOW, ZoneOffset.UTC));
        var policyCalled = new AtomicBoolean(false);
        ServiceAuthorizationPolicyPort policy = request -> {
            policyCalled.set(true);
            return Uni.createFrom().item(AccessDecision.allow("must not run"));
        };
        var service = new ServiceAuthorizationService(identityService, policy);

        assertThrows(SecurityException.class,
                () -> service.authorize(new ServiceExecutionCredential("opaque"), UUID.randomUUID(),
                        "numou-accounting", ActionType.READ, "ledger", "ledger-1")
                        .await().indefinitely());
        assertFalse(policyCalled.get());
    }

    private static ServiceExecutionIdentity identity(UUID tenant, String audience) {
        return new ServiceExecutionIdentity(PrincipalId.generate(), tenant, "accounting-worker",
                "https://workload-identity.internal", audience,
                Set.of("journal.read", "journal.post"), "token-456",
                NOW.minusSeconds(30), NOW.plusSeconds(60));
    }
}
