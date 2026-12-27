package tech.kayys.numou.security.registration.postgres;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.ServiceCapabilityGrant;
import tech.kayys.numou.security.domain.authorization.ServicePrincipalRegistration;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.valueobject.ActionType;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;

@Testcontainers(disabledWithoutDocker = true)
class PostgresServicePrincipalRegistrationRepositoryTest {
    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");
    static PostgresServicePrincipalRegistrationRepository repository;
    static UUID tenant;
    static UUID principal;

    @BeforeAll
    static void migrate() throws Exception {
        var admin = adminDataSource();
        Flyway.configure().dataSource(admin).locations("classpath:db/migration").load().migrate();
        try (var connection = admin.getConnection(); var statement = connection.createStatement()) {
            statement.execute("CREATE ROLE service_registration_app LOGIN PASSWORD 'registration-test-password'");
            statement.execute("""
                    GRANT SELECT, INSERT, UPDATE, DELETE ON
                    security_service_registration, security_service_registration_audience,
                    security_service_registration_capability, security_service_registration_outbox
                    TO service_registration_app
                    """);
        }
        tenant = UUID.randomUUID();
        principal = UUID.randomUUID();
        repository = new PostgresServicePrincipalRegistrationRepository(dataSource(tenant));
    }

    @Test
    void persistsAggregateAndTransactionalOutbox() throws Exception {
        var value = registration(tenant, principal);
        assertThat(repository.createIfAbsent(value).await().indefinitely()).isTrue();
        var loaded = repository.findByPrincipal(TenantId.of(tenant), PrincipalId.of(principal))
                .await().indefinitely().orElseThrow();
        assertThat(loaded).isEqualTo(value);
        try (var connection = adminDataSource().getConnection();
             var statement = connection.createStatement();
             var rows = statement.executeQuery("SELECT event_type, aggregate_version FROM security_service_registration_outbox")) {
            assertThat(rows.next()).isTrue();
            assertThat(rows.getString(1)).isEqualTo("REGISTERED");
            assertThat(rows.getLong(2)).isZero();
        }
    }

    @Test
    void concurrentDuplicateCreateHasExactlyOneWinner() {
        UUID newPrincipal = UUID.randomUUID();
        var value = registration(tenant, newPrincipal);
        var first = CompletableFuture.supplyAsync(() -> repository.createIfAbsent(value).await().indefinitely());
        var second = CompletableFuture.supplyAsync(() -> repository.createIfAbsent(value).await().indefinitely());
        assertThat(java.util.stream.Stream.of(first.join(), second.join()).filter(Boolean::booleanValue).count())
                .isEqualTo(1);
    }

    @Test
    void tenantPredicatesAllowSamePrincipalInDifferentTenantsWithoutDisclosure() {
        UUID otherTenant = UUID.randomUUID();
        var otherRepository = new PostgresServicePrincipalRegistrationRepository(dataSource(otherTenant));
        var first = registration(tenant, principal);
        var second = registration(otherTenant, principal);
        assertThat(repository.createIfAbsent(first).await().indefinitely()).isTrue();
        assertThat(otherRepository.createIfAbsent(second).await().indefinitely()).isTrue();
        assertThat(repository.findByPrincipal(TenantId.of(tenant), PrincipalId.of(principal))
                .await().indefinitely()).isPresent();
        assertThat(otherRepository.findByPrincipal(TenantId.of(otherTenant), PrincipalId.of(principal))
                .await().indefinitely()).isPresent();
        assertThat(repository.findById(TenantId.of(tenant), second.id()).await().indefinitely()).isEmpty();
    }

    @Test
    void staleUpdateAndRevokedRegistrationCannotBeRewritten() {
        UUID newPrincipal = UUID.randomUUID();
        var initial = registration(tenant, newPrincipal);
        assertThat(repository.createIfAbsent(initial).await().indefinitely()).isTrue();
        var suspended = initial.suspend(Instant.parse("2026-12-27T01:00:00Z"));
        assertThat(repository.replaceIfVersion(TenantId.of(tenant), suspended, 0).await().indefinitely()).isTrue();
        assertThat(repository.replaceIfVersion(TenantId.of(tenant), suspended, 0).await().indefinitely()).isFalse();
        var revoked = suspended.revoke(Instant.parse("2026-12-27T02:00:00Z"));
        assertThat(repository.replaceIfVersion(TenantId.of(tenant), revoked, 1).await().indefinitely()).isTrue();

        // Deliberately construct a stale ACTIVE snapshot to prove the SQL predicate is a second guard.
        var staleActive = new ServicePrincipalRegistration(initial.id(), initial.tenantId(), initial.principalId(),
                initial.serviceName(), initial.issuer(), initial.audiences(), initial.capabilities(),
                initial.status(), initial.effectiveAt(), initial.expiresAt(), initial.createdAt(),
                Instant.parse("2026-12-27T04:00:00Z"), null, 2);
        assertThat(repository.replaceIfVersion(TenantId.of(tenant), staleActive, 2).await().indefinitely()).isFalse();
    }

    private static ServicePrincipalRegistration registration(UUID tenantId, UUID principalId) {
        Instant now = Instant.parse("2026-12-27T00:00:00Z");
        return ServicePrincipalRegistration.register(TenantId.of(tenantId), PrincipalId.of(principalId),
                "numou-accounting", "https://issuer.internal", Set.of("numou-accounting", "numou-jobs"),
                Set.of(new ServiceCapabilityGrant("accounting.invoice.read", ActionType.READ, "accounting-invoice")),
                now, null, now);
    }

    private static PGSimpleDataSource dataSource(UUID tenantId) {
        var source = new PGSimpleDataSource();
        source.setURL(POSTGRES.getJdbcUrl());
        source.setUser("service_registration_app");
        source.setPassword("registration-test-password");
        source.setOptions("-c app.tenant_id=" + tenantId);
        return source;
    }

    private static PGSimpleDataSource adminDataSource() {
        var source = new PGSimpleDataSource();
        source.setURL(POSTGRES.getJdbcUrl());
        source.setUser(POSTGRES.getUsername());
        source.setPassword(POSTGRES.getPassword());
        return source;
    }
}
