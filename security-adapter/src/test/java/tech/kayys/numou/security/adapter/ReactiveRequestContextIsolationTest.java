package tech.kayys.numou.security.adapter;

import io.quarkus.test.junit.QuarkusTest;
import io.smallrye.mutiny.Uni;
import io.smallrye.mutiny.infrastructure.Infrastructure;
import io.quarkus.arc.Arc;
import jakarta.enterprise.context.ContextNotActiveException;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.application.context.SecurityContext;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.time.Duration;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

@QuarkusTest
class ReactiveRequestContextIsolationTest {

    @Inject
    CurrentRequestSecurityContextProvider securityContextProvider;

    @Inject
    VerifiedExecutionContextProvider executionContextProvider;

    @Test
    void concurrentRequestScopesRemainIsolatedAcrossMutinyThreadHops() throws Exception {
        var ready = new CountDownLatch(2);
        var release = new CountDownLatch(1);
        var executor = Executors.newFixedThreadPool(2);
        try {
            var first = executor.submit(() -> executeRequest(
                    UUID.randomUUID(), "request-a", ready, release));
            var second = executor.submit(() -> executeRequest(
                    UUID.randomUUID(), "request-b", ready, release));

            assertTrue(ready.await(5, TimeUnit.SECONDS),
                    "both independent request contexts should be established");
            release.countDown();

            String firstTenant = first.get(10, TimeUnit.SECONDS);
            String secondTenant = second.get(10, TimeUnit.SECONDS);

            assertNotEquals(firstTenant, secondTenant);
        } finally {
            release.countDown();
            executor.shutdownNow();
        }
    }

    @Test
    void requestIdentityIsUnavailableAfterRequestScopeEnds() {
        assertThrows(ContextNotActiveException.class, securityContextProvider::current);
        assertThrows(ContextNotActiveException.class, executionContextProvider::current);
    }

    private String executeRequest(
            UUID tenantValue,
            String handle,
            CountDownLatch ready,
            CountDownLatch release) throws Exception {
        var requestContext = Arc.container().requestContext();
        requestContext.activate();
        try {
            var tenant = TenantId.of(tenantValue);
            var principal = Principal.of(PrincipalId.of(UUID.randomUUID()), handle, tenant);
            Arc.container().instance(CurrentSecurity.class).get().set(
                    new SecurityContext(principal, tenant.value(), Set.of("social-graph-member"), "127.0.0.1"));

            ready.countDown();
            assertTrue(release.await(5, TimeUnit.SECONDS));

            return Uni.createFrom().item("continue")
                    .emitOn(Infrastructure.getDefaultExecutor())
                    .map(ignored -> {
                        var security = securityContextProvider.require();
                        var execution = executionContextProvider.current();
                        assertEquals(tenant, security.tenantId());
                        assertEquals(principal.id(), security.principal().id());
                        assertEquals(tenant, execution.requireTenant());
                        assertEquals(principal.id().toString(), execution.actorId().value());
                        return security.tenantId().value().toString();
                    })
                    .await().atMost(Duration.ofSeconds(5));
        } finally {
            requestContext.terminate();
        }
    }
}
