package tech.kayys.numou.security.audit.postgres;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tech.kayys.numou.security.domain.audit.AuditEntry;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Testcontainers(disabledWithoutDocker = true)
class PostgresAuditStoreAdapterTest {

    @Container
    static final PostgreSQLContainer<?> POSTGRES =
            new PostgreSQLContainer<>("postgres:16-alpine");

    static UUID tenantId;
    static PostgresAuditStoreAdapter adapter;

    @BeforeAll
    static void migrateAndCreateAdapter() {
        tenantId = UUID.randomUUID();
        PGSimpleDataSource migrationDataSource = dataSource(null);
        Flyway.configure()
                .dataSource(migrationDataSource)
                .locations("classpath:db/migration")
                .load()
                .migrate();
        adapter = new PostgresAuditStoreAdapter(dataSource(tenantId));
    }

    @Test
    void appendsAndReadsAuditEntriesWithinTheTrustedTenantContext() {
        String resourceId = UUID.randomUUID().toString();
        AuditEntry first = entry(tenantId, "CREATED", resourceId, Instant.parse("2026-01-01T00:00:00Z"));
        AuditEntry second = entry(tenantId, "UPDATED", resourceId, Instant.parse("2026-01-02T00:00:00Z"));

        adapter.appendAll(List.of(first, second)).await().indefinitely();

        assertThat(adapter.findByResource("invoice", resourceId).await().indefinitely())
                .extracting(AuditEntry::action)
                .containsExactly("CREATED", "UPDATED");
    }

    @Test
    void rowLevelSecurityHidesAnotherTenantsAuditEntries() {
        String resourceId = UUID.randomUUID().toString();
        UUID otherTenant = UUID.randomUUID();
        adapter.append(entry(tenantId, "CREATED", resourceId, Instant.now())).await().indefinitely();

        PostgresAuditStoreAdapter otherTenantAdapter =
                new PostgresAuditStoreAdapter(dataSource(otherTenant));

        assertThat(otherTenantAdapter.findByResource("invoice", resourceId).await().indefinitely())
                .isEmpty();
    }

    @Test
    void databaseRejectsAuditMutation() throws Exception {
        String resourceId = UUID.randomUUID().toString();
        adapter.append(entry(tenantId, "CREATED", resourceId, Instant.now())).await().indefinitely();

        try (var connection = dataSource(tenantId).getConnection();
             var statement = connection.prepareStatement(
                     "UPDATE platform_audit SET action = 'TAMPERED' WHERE resource_id = ?")) {
            statement.setString(1, resourceId);
            assertThatThrownBy(statement::executeUpdate)
                    .isInstanceOf(java.sql.SQLException.class)
                    .hasMessageContaining("platform_audit is append-only");
        }
    }

    private static AuditEntry entry(UUID tenant, String action, String resourceId, Instant occurredAt) {
        return new AuditEntry("test-actor", tenant.toString(), action, "invoice", resourceId,
                occurredAt.toString(), "correlation-" + resourceId, "{}");
    }

    private static PGSimpleDataSource dataSource(UUID tenant) {
        PGSimpleDataSource dataSource = new PGSimpleDataSource();
        dataSource.setURL(POSTGRES.getJdbcUrl());
        dataSource.setUser(POSTGRES.getUsername());
        dataSource.setPassword(POSTGRES.getPassword());
        if (tenant != null) {
            dataSource.setOptions("-c app.tenant_id=" + tenant);
        }
        return dataSource;
    }
}
