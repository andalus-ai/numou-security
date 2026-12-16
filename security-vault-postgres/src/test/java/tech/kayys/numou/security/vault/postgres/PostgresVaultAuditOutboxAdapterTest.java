package tech.kayys.numou.security.vault.postgres;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.postgresql.ds.PGSimpleDataSource;
import tech.kayys.numou.security.vault.domain.SecretId;
import tech.kayys.numou.security.vault.domain.VaultId;

import javax.sql.DataSource;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@Testcontainers(disabledWithoutDocker = true)
class PostgresVaultAuditOutboxAdapterTest {
    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");

    private DataSource dataSource;
    private PostgresVaultAuditOutboxAdapter outbox;

    @BeforeEach
    void setUp() throws Exception {
        PGSimpleDataSource source = new PGSimpleDataSource();
        source.setUrl(POSTGRES.getJdbcUrl());
        source.setUser(POSTGRES.getUsername());
        source.setPassword(POSTGRES.getPassword());
        dataSource = source;
        outbox = new PostgresVaultAuditOutboxAdapter(dataSource);
        try (Connection connection = dataSource.getConnection(); Statement statement = connection.createStatement()) {
            statement.execute("DROP TABLE IF EXISTS vault_secret_lifecycle");
            statement.execute("DROP TABLE IF EXISTS vault_audit_outbox");
            statement.execute("DROP TABLE IF EXISTS vault_secret_version");
            executeMigration(statement, "/db/migration/V1__vault_secret_versions_and_audit_outbox.sql");
            executeMigration(statement, "/db/migration/V2__vault_audit_outbox_leases.sql");
        }
    }

    @Test
    void leasePreventsSecondWorkerFromClaimingUntilExpiryAndAllowsRecoveryAfterExpiry() throws Exception {
        UUID eventId = insertEvent();
        Instant now = Instant.parse("2026-12-16T00:00:00Z");

        var firstClaim = outbox.claimDue("worker-a", now, now.plusSeconds(30), 10)
                .await().indefinitely();
        assertEquals(1, firstClaim.size());
        assertEquals(eventId, firstClaim.getFirst().eventId());
        assertEquals(1, firstClaim.getFirst().attempts());

        assertTrue(outbox.claimDue("worker-b", now.plusSeconds(1), now.plusSeconds(31), 10)
                .await().indefinitely().isEmpty());

        var recovered = outbox.claimDue("worker-b", now.plusSeconds(31), now.plusSeconds(61), 10)
                .await().indefinitely();
        assertEquals(1, recovered.size());
        assertEquals(eventId, recovered.getFirst().eventId());
        assertEquals(2, recovered.getFirst().attempts());

        assertThrows(IllegalStateException.class, () -> outbox.markPublished(eventId, "worker-a", now.plusSeconds(32))
                .await().indefinitely());
        outbox.markPublished(eventId, "worker-b", now.plusSeconds(33)).await().indefinitely();

        assertTrue(outbox.claimDue("worker-c", now.plusSeconds(40), now.plusSeconds(70), 10)
                .await().indefinitely().isEmpty());
    }

    @Test
    void expiredLeaseAtAttemptLimitIsMovedToDeadLetterWithoutReclaim() throws Exception {
        UUID eventId = insertEvent();
        Instant now = Instant.parse("2026-12-16T00:00:00Z");
        try (Connection connection = dataSource.getConnection();
             var update = connection.prepareStatement("""
                     UPDATE vault_audit_outbox
                     SET attempts = 12, lease_owner = 'abandoned-worker',
                         lease_until = ?, next_attempt_at = ?
                     WHERE event_id = ?
                     """)) {
            update.setObject(1, java.sql.Timestamp.from(now.minusSeconds(1)));
            update.setObject(2, java.sql.Timestamp.from(now.minusSeconds(60)));
            update.setObject(3, eventId);
            assertEquals(1, update.executeUpdate());
        }

        assertTrue(outbox.claimDue("worker-b", now, now.plusSeconds(30), 10)
                .await().indefinitely().isEmpty());

        try (Connection connection = dataSource.getConnection();
             var query = connection.prepareStatement("""
                     SELECT dead_lettered_at, lease_owner, lease_until
                     FROM vault_audit_outbox WHERE event_id = ?
                     """)) {
            query.setObject(1, eventId);
            try (var result = query.executeQuery()) {
                assertTrue(result.next());
                assertNotNull(result.getTimestamp("dead_lettered_at"));
                assertNull(result.getString("lease_owner"));
                assertNull(result.getTimestamp("lease_until"));
            }
        }
    }

    @Test
    void expiredLeaseOwnerCannotAcknowledgeOrReschedule() throws Exception {
        UUID eventId = insertEvent();
        try (Connection connection = dataSource.getConnection();
             var update = connection.prepareStatement("""
                     UPDATE vault_audit_outbox
                     SET lease_owner = 'expired-worker',
                         lease_until = CURRENT_TIMESTAMP - INTERVAL '1 second'
                     WHERE event_id = ?
                     """)) {
            update.setObject(1, eventId);
            assertEquals(1, update.executeUpdate());
        }

        assertThrows(IllegalStateException.class, () -> outbox.markPublished(
                eventId, "expired-worker", Instant.now()).await().indefinitely());
        assertThrows(IllegalStateException.class, () -> outbox.reschedule(
                eventId, "expired-worker", Instant.now().plusSeconds(5),
                "PublishFailure", false).await().indefinitely());
    }

    private UUID insertEvent() throws Exception {
        UUID tenant = UUID.randomUUID();
        UUID vault = VaultId.generate().value();
        UUID secret = SecretId.generate().value();
        UUID event = UUID.randomUUID();
        Instant now = Instant.parse("2026-12-16T00:00:00Z");
        try (Connection connection = dataSource.getConnection()) {
            try (var version = connection.prepareStatement("""
                    INSERT INTO vault_secret_version
                        (tenant_id, vault_id, secret_id, secret_version, encryption_algorithm,
                         format_version, key_id, ciphertext, created_at)
                    VALUES (?, ?, ?, 1, 'AES-256-GCM-ENVELOPE', 1, 'kms/key/v1', ?, ?)
                    """)) {
                version.setObject(1, tenant);
                version.setObject(2, vault);
                version.setObject(3, secret);
                version.setBytes(4, new byte[]{1, 2, 3});
                version.setObject(5, java.sql.Timestamp.from(now));
                version.executeUpdate();
            }
            try (var insert = connection.prepareStatement("""
                    INSERT INTO vault_audit_outbox
                        (event_id, tenant_id, vault_id, secret_id, secret_version,
                         actor, event_type, details, occurred_at, next_attempt_at)
                    VALUES (?, ?, ?, ?, 1, 'operator', 'SECRET_CREATED', '', ?, ?)
                    """)) {
                insert.setObject(1, event);
                insert.setObject(2, tenant);
                insert.setObject(3, vault);
                insert.setObject(4, secret);
                insert.setObject(5, java.sql.Timestamp.from(now));
                insert.setObject(6, java.sql.Timestamp.from(now));
                insert.executeUpdate();
            }
        }
        return event;
    }

    private static void executeMigration(Statement statement, String resource) throws Exception {
        try (InputStream migration = PostgresVaultAuditOutboxAdapterTest.class.getResourceAsStream(resource)) {
            assertNotNull(migration, "Missing migration " + resource);
            String[] commands = new String(migration.readAllBytes(), StandardCharsets.UTF_8).split(";");
            for (String command : commands) {
                if (!command.isBlank()) statement.execute(command);
            }
        }
    }
}
