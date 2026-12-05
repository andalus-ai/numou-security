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
    static String legacyResourceId;
    static PostgresAuditStoreAdapter adapter;

    @BeforeAll
    static void migrateAndCreateAdapter() {
        tenantId = UUID.randomUUID();
        legacyResourceId = "legacy-audit-row";
        PGSimpleDataSource migrationDataSource = adminDataSource();
        try (var connection = migrationDataSource.getConnection();
             var statement = connection.createStatement()) {
            statement.execute("""
                    CREATE TABLE platform_audit (
                        audit_id bigserial PRIMARY KEY,
                        tenant_id uuid NOT NULL,
                        actor text NOT NULL,
                        action text NOT NULL,
                        resource text NOT NULL,
                        resource_id text NOT NULL DEFAULT '',
                        occurred_at timestamptz NOT NULL,
                        correlation_id text NOT NULL DEFAULT '',
                        changes text NOT NULL DEFAULT ''
                    )
                    """);
            try (var insert = connection.prepareStatement("""
                    INSERT INTO platform_audit
                        (tenant_id, actor, action, resource, resource_id, occurred_at, correlation_id, changes)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """)) {
                insert.setObject(1, tenantId);
                insert.setString(2, "legacy-actor");
                insert.setString(3, "LEGACY_CREATED");
                insert.setString(4, "invoice");
                insert.setString(5, legacyResourceId);
                insert.setObject(6, java.time.OffsetDateTime.parse("2026-01-01T00:00:00Z"));
                insert.setString(7, "legacy-correlation");
                insert.setString(8, "{}");
                insert.executeUpdate();
            }
        } catch (java.sql.SQLException failure) {
            throw new IllegalStateException("Unable to prepare legacy Core audit schema", failure);
        }
        Flyway.configure()
                .baselineOnMigrate(true)
                .dataSource(migrationDataSource)
                .locations("classpath:db/migration")
                .load()
                .migrate();
        try (var connection = migrationDataSource.getConnection();
             var statement = connection.createStatement()) {
            statement.execute("CREATE ROLE numou_audit_app LOGIN PASSWORD 'audit-test-password'");
            statement.execute("GRANT SELECT, INSERT ON platform_audit TO numou_audit_app");
            statement.execute("GRANT USAGE, SELECT ON SEQUENCE platform_audit_audit_id_seq TO numou_audit_app");
        } catch (java.sql.SQLException failure) {
            throw new IllegalStateException("Unable to create least-privilege audit test role", failure);
        }
        adapter = new PostgresAuditStoreAdapter(dataSource(tenantId));
    }

    @Test
    void adoptsExistingCoreAuditRowsWithoutRewritingHistory() {
        assertThat(adapter.findByResource("invoice", legacyResourceId).await().indefinitely())
                .extracting(AuditEntry::action)
                .containsExactly("LEGACY_CREATED");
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

        try (var connection = adminDataSource().getConnection();
             var statement = connection.prepareStatement(
                     "TRUNCATE TABLE platform_audit")) {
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
        dataSource.setUser("numou_audit_app");
        dataSource.setPassword("audit-test-password");
        if (tenant != null) {
            dataSource.setOptions("-c app.tenant_id=" + tenant);
        }
        return dataSource;
    }

    private static PGSimpleDataSource adminDataSource() {
        PGSimpleDataSource dataSource = new PGSimpleDataSource();
        dataSource.setURL(POSTGRES.getJdbcUrl());
        dataSource.setUser(POSTGRES.getUsername());
        dataSource.setPassword(POSTGRES.getPassword());
        return dataSource;
    }
}
