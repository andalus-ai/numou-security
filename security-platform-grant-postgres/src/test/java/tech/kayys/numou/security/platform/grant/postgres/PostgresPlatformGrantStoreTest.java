package tech.kayys.numou.security.platform.grant.postgres;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.postgresql.ds.PGSimpleDataSource;
import tech.kayys.numou.security.domain.authorization.PlatformGrant;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.spi.context.VerifiedPlatformPrincipalContext;
import tech.kayys.numou.security.spi.port.CurrentPlatformPrincipalContextPort;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

@Testcontainers(disabledWithoutDocker = true)
class PostgresPlatformGrantStoreTest {
    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");

    private static DataSource dataSource;
    private static VerifiedPlatformPrincipalContext actor;

    @BeforeAll
    static void migrate() {
        PGSimpleDataSource source = new PGSimpleDataSource();
        source.setURL(POSTGRES.getJdbcUrl());
        source.setUser(POSTGRES.getUsername());
        source.setPassword(POSTGRES.getPassword());
        dataSource = source;
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();

        actor = new VerifiedPlatformPrincipalContext(
                Principal.platform(PrincipalId.generate(), "platform-operator"),
                "https://identity.example.test",
                Instant.parse("2026-12-28T00:00:00Z"),
                "authn-evidence:integration-test");
    }

    private PostgresPlatformGrantStore store() {
        CurrentPlatformPrincipalContextPort context = () -> Optional.of(actor);
        return new PostgresPlatformGrantStore(dataSource, context);
    }

    private PlatformGrant grant(UUID id, PrincipalId subject) {
        return new PlatformGrant(
                id, subject, "accounting.psak.publish", "accounting-standard-release",
                "psak-118-2027", Instant.parse("2027-01-01T00:00:00Z"),
                Instant.parse("2028-01-01T00:00:00Z"), null, 0);
    }

    @Test
    void createsGrantAndGrantedEventAtomicallyAndMatchesExactResource() throws Exception {
        UUID id = UUID.randomUUID();
        PrincipalId subject = PrincipalId.generate();
        PostgresPlatformGrantStore store = store();

        store.create(grant(id, subject), "Approved platform publication authority").await().indefinitely();

        List<PlatformGrant> exact = store.findApplicable(subject, "accounting.psak.publish",
                "accounting-standard-release", "psak-118-2027",
                Instant.parse("2027-06-01T00:00:00Z")).await().indefinitely();
        assertEquals(1, exact.size());
        assertEquals(id, exact.get(0).id());
        assertTrue(store.findApplicable(subject, "accounting.psak.publish",
                "accounting-standard-release", "another-release",
                Instant.parse("2027-06-01T00:00:00Z")).await().indefinitely().isEmpty());

        try (Connection connection = dataSource.getConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT count(*) FROM security_platform_grant_event WHERE grant_id=? AND event_type='GRANTED'")) {
            statement.setObject(1, id);
            try (ResultSet rows = statement.executeQuery()) {
                assertTrue(rows.next());
                assertEquals(1, rows.getLong(1));
            }
        }
    }

    @Test
    void revocationIsOptimisticAndRemovesGrantFromSubsequentAuthorizationReads() throws Exception {
        UUID id = UUID.randomUUID();
        PrincipalId subject = PrincipalId.generate();
        PostgresPlatformGrantStore store = store();
        store.create(grant(id, subject), "Initial grant").await().indefinitely();

        assertTrue(store.revoke(id, 0, "Operator revoked grant").await().indefinitely());
        assertFalse(store.revoke(id, 0, "Duplicate revocation").await().indefinitely());
        assertTrue(store.findApplicable(subject, "accounting.psak.publish",
                "accounting-standard-release", "psak-118-2027",
                Instant.parse("2027-06-01T00:00:00Z")).await().indefinitely().isEmpty());

        try (Connection connection = dataSource.getConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT version, revoked_at FROM security_platform_grant WHERE grant_id=?")) {
            statement.setObject(1, id);
            try (ResultSet rows = statement.executeQuery()) {
                assertTrue(rows.next());
                assertEquals(1, rows.getLong("version"));
                assertNotNull(rows.getTimestamp("revoked_at"));
            }
        }
    }

    @Test
    void concurrentRevocationsAllowOnlyOneExpectedVersionWinner() throws Exception {
        UUID id = UUID.randomUUID();
        PostgresPlatformGrantStore store = store();
        store.create(grant(id, PrincipalId.generate()), "Concurrency fixture").await().indefinitely();

        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        var executor = Executors.newFixedThreadPool(2);
        try {
            var first = executor.submit(() -> revokeAfterBarrier(store, id, ready, start));
            var second = executor.submit(() -> revokeAfterBarrier(store, id, ready, start));
            assertTrue(ready.await(5, TimeUnit.SECONDS));
            start.countDown();
            boolean firstResult = first.get(10, TimeUnit.SECONDS);
            boolean secondResult = second.get(10, TimeUnit.SECONDS);
            assertNotEquals(firstResult, secondResult);
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void eventFailureRollsBackGrantMutation() throws Exception {
        UUID id = UUID.randomUUID();
        try (Connection connection = dataSource.getConnection(); Statement statement = connection.createStatement()) {
            statement.execute("""
                    CREATE OR REPLACE FUNCTION reject_platform_grant_event() RETURNS trigger AS $$
                    BEGIN RAISE EXCEPTION 'forced event failure'; END;
                    $$ LANGUAGE plpgsql
                    """);
            statement.execute("""
                    CREATE TRIGGER reject_platform_grant_event_trigger
                    BEFORE INSERT ON security_platform_grant_event
                    FOR EACH ROW EXECUTE FUNCTION reject_platform_grant_event()
                    """);
        }

        try {
            assertThrows(RuntimeException.class, () -> store().create(
                    grant(id, PrincipalId.generate()), "Rollback verification").await().indefinitely());
            try (Connection connection = dataSource.getConnection();
                 PreparedStatement statement = connection.prepareStatement(
                         "SELECT count(*) FROM security_platform_grant WHERE grant_id=?")) {
                statement.setObject(1, id);
                try (ResultSet rows = statement.executeQuery()) {
                    assertTrue(rows.next());
                    assertEquals(0, rows.getLong(1));
                }
            }
        } finally {
            try (Connection connection = dataSource.getConnection(); Statement statement = connection.createStatement()) {
                statement.execute("DROP TRIGGER IF EXISTS reject_platform_grant_event_trigger ON security_platform_grant_event");
                statement.execute("DROP FUNCTION IF EXISTS reject_platform_grant_event()");
            }
        }
    }

    private static boolean revokeAfterBarrier(
            PostgresPlatformGrantStore store, UUID id, CountDownLatch ready, CountDownLatch start) throws Exception {
        ready.countDown();
        if (!start.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("start barrier timed out");
        return store.revoke(id, 0, "Concurrent revocation").await().indefinitely();
    }
}
