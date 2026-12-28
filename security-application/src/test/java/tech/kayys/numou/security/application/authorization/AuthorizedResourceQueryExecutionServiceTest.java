package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.authorization.PrincipalKind;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.valueobject.ActionType;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.port.AuthorizedResourceQueryRepositoryPort;
import tech.kayys.numou.security.spi.port.CurrentPrincipalContextPort;
import tech.kayys.numou.security.spi.query.*;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

class AuthorizedResourceQueryExecutionServiceTest {
    private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");
    private static final TenantId TENANT = TenantId.of(UUID.fromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));
    private static final PrincipalId PRINCIPAL_ID = PrincipalId.of(UUID.fromString("cccccccc-cccc-cccc-cccc-cccccccccccc"));
    private static final Principal PRINCIPAL = Principal.of(PRINCIPAL_ID, "operator", TENANT);

    @Test
    void delegatesOnlyMatchingCurrentPrincipalAndBoundedPage() {
        var called = new AtomicBoolean();
        AuthorizedResourceQueryRepositoryPort<String> repository = (authorization, page) -> {
            called.set(true);
            assertEquals(10, page.pageSize());
            assertNotNull(authorization.policyScope());
            assertNotNull(authorization.resourceScope());
            return Uni.createFrom().item(new AuthorizedResourcePage<>(List.of("row-1"), null));
        };
        var service = service(repository, context(PRINCIPAL));
        var result = service.execute(query(NOW.plusSeconds(60), 20),
                new AuthorizedResourcePageRequest(10, null)).await().indefinitely();

        assertTrue(called.get());
        assertEquals(List.of("row-1"), result.items());
    }

    @Test
    void rejectsCrossPrincipalScopeBeforeRepositoryInvocation() {
        var called = new AtomicBoolean();
        AuthorizedResourceQueryRepositoryPort<String> repository = (authorization, page) -> {
            called.set(true);
            return Uni.createFrom().item(new AuthorizedResourcePage<>(List.of(), null));
        };
        var other = Principal.of(PrincipalId.of(UUID.randomUUID()), "other", TENANT);
        var service = service(repository, context(other));

        assertThrows(SecurityException.class, () -> service.execute(
                query(NOW.plusSeconds(60), 20), new AuthorizedResourcePageRequest(10, null))
                .await().indefinitely());
        assertFalse(called.get());
    }

    @Test
    void rejectsExpiredAuthorizationBeforeRepositoryInvocation() {
        var called = new AtomicBoolean();
        AuthorizedResourceQueryRepositoryPort<String> repository = (authorization, page) -> {
            called.set(true);
            return Uni.createFrom().item(new AuthorizedResourcePage<>(List.of(), null));
        };

        assertThrows(SecurityException.class, () -> service(repository, context(PRINCIPAL)).execute(
                query(NOW, 20), new AuthorizedResourcePageRequest(10, null)).await().indefinitely());
        assertFalse(called.get());
    }

    @Test
    void rejectsPageLargerThanOwnerScopeMaximum() {
        var called = new AtomicBoolean();
        AuthorizedResourceQueryRepositoryPort<String> repository = (authorization, page) -> {
            called.set(true);
            return Uni.createFrom().item(new AuthorizedResourcePage<>(List.of(), null));
        };

        assertThrows(SecurityException.class, () -> service(repository, context(PRINCIPAL)).execute(
                query(NOW.plusSeconds(60), 5), new AuthorizedResourcePageRequest(6, null))
                .await().indefinitely());
        assertFalse(called.get());
    }

    @Test
    void rejectsServicePrincipalFromHumanTenantQueryPath() {
        var called = new AtomicBoolean();
        AuthorizedResourceQueryRepositoryPort<String> repository = (authorization, page) -> {
            called.set(true);
            return Uni.createFrom().item(new AuthorizedResourcePage<>(List.of(), null));
        };
        var servicePrincipal = Principal.service(PrincipalId.of(UUID.randomUUID()), "worker", TENANT);

        assertThrows(SecurityException.class, () -> service(repository, context(servicePrincipal)).execute(
                query(NOW.plusSeconds(60), 20), new AuthorizedResourcePageRequest(10, null))
                .await().indefinitely());
        assertFalse(called.get());
    }

    @Test
    void rejectsRepositoryReturningMoreRowsThanRequested() {
        AuthorizedResourceQueryRepositoryPort<String> repository = (authorization, page) ->
                Uni.createFrom().item(new AuthorizedResourcePage<>(
                        List.of("1", "2", "3"), null));

        assertThrows(SecurityException.class, () -> service(repository, context(PRINCIPAL)).execute(
                query(NOW.plusSeconds(60), 20), new AuthorizedResourcePageRequest(2, null))
                .await().indefinitely());
    }

    private static AuthorizedResourceQueryExecutionService<String> service(
            AuthorizedResourceQueryRepositoryPort<String> repository,
            VerifiedPrincipalContext context) {
        CurrentPrincipalContextPort current = () -> Optional.of(context);
        return new AuthorizedResourceQueryExecutionService<>(
                current, repository, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static VerifiedPrincipalContext context(Principal principal) {
        return new VerifiedPrincipalContext(principal, TENANT);
    }

    private static AuthorizedResourceQuery query(Instant expiresAt, int maxPageSize) {
        var policy = new PolicyQueryScope(UUID.randomUUID(), TENANT, PRINCIPAL_ID,
                "accounting-ledger", ActionType.READ, true, Set.of(), Set.of("blocked"), expiresAt);
        var owner = new ResourceQueryScope(UUID.randomUUID(), TENANT, PRINCIPAL_ID,
                "accounting-ledger", "finance", ActionType.READ, ResourceQueryScopeKind.RESTRICTED,
                maxPageSize, expiresAt);
        return new AuthorizedResourceQuery(policy, owner);
    }
}
