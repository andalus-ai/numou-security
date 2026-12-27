package tech.kayys.numou.security.platform.principal.postgres.manifest;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.postgresql.ds.PGSimpleDataSource;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.*;

@Testcontainers(disabledWithoutDocker = true)
class PostgresPlatformEnrollmentManifestImportAdapterTest {
    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");
    private static PGSimpleDataSource dataSource;
    private static PostgresPlatformEnrollmentManifestImportAdapter adapter;

    @BeforeAll
    static void setUp() {
        dataSource = new PGSimpleDataSource();
        dataSource.setURL(POSTGRES.getJdbcUrl());
        dataSource.setUser(POSTGRES.getUsername());
        dataSource.setPassword(POSTGRES.getPassword());
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();
        adapter = new PostgresPlatformEnrollmentManifestImportAdapter(dataSource);
    }

    @Test
    void importsEnrollmentEventAuditAndOutboxInOneTransaction() throws Exception {
        var manifest = manifest("nonce-atomic", List.of(entry(101, 201, "subject-atomic")));
        assertEquals(PlatformEnrollmentManifestImportPort.ImportResult.IMPORTED,
                adapter.importAtomically(manifest, "a".repeat(64), Instant.parse("2026-12-28T00:00:00Z"))
                        .await().indefinitely());
        assertEquals(1, count("security_platform_principal_enrollment"));
        assertEquals(1, count("security_platform_principal_enrollment_event"));
        assertEquals(1, count("security_platform_principal_enrollment_audit"));
        assertEquals(1, count("security_platform_principal_enrollment_outbox"));
        assertEquals(1, count("security_platform_enrollment_manifest_import"));
    }

    @Test
    void identicalReplayIsANoopAndDoesNotDuplicateEvents() throws Exception {
        var manifest = manifest("nonce-replay", List.of(entry(102, 202, "subject-replay")));
        var at = Instant.parse("2026-12-28T00:00:00Z");
        assertEquals(PlatformEnrollmentManifestImportPort.ImportResult.IMPORTED,
                adapter.importAtomically(manifest, "b".repeat(64), at).await().indefinitely());
        assertEquals(PlatformEnrollmentManifestImportPort.ImportResult.IDENTICAL_REPLAY,
                adapter.importAtomically(manifest, "b".repeat(64), at).await().indefinitely());
        assertEquals(1, countByNonce("production:nonce-replay"));
        assertEquals(1, countBySubject("subject-replay"));
    }

    @Test
    void concurrentIdenticalImportsSerializeToOneCommitAndOneReplay() throws Exception {
        var manifest = manifest("nonce-concurrent", List.of(entry(107, 207, "subject-concurrent")));
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            var first = CompletableFuture.supplyAsync(() ->
                    adapter.importAtomically(manifest, "f".repeat(64), Instant.now()).await().indefinitely(), executor);
            var second = CompletableFuture.supplyAsync(() ->
                    adapter.importAtomically(manifest, "f".repeat(64), Instant.now()).await().indefinitely(), executor);
            var results = List.of(first.get(), second.get());
            assertEquals(1, results.stream().filter(r -> r == PlatformEnrollmentManifestImportPort.ImportResult.IMPORTED).count());
            assertEquals(1, results.stream().filter(r -> r == PlatformEnrollmentManifestImportPort.ImportResult.IDENTICAL_REPLAY).count());
            assertEquals(1, countBySubject("subject-concurrent"));
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void nonceReuseWithDifferentDigestIsRejected() {
        var first = manifest("nonce-collision", List.of(entry(103, 203, "subject-first")));
        var second = manifest("nonce-collision", List.of(entry(104, 204, "subject-second")));
        adapter.importAtomically(first, "c".repeat(64), Instant.now()).await().indefinitely();
        assertThrows(RuntimeException.class, () ->
                adapter.importAtomically(second, "d".repeat(64), Instant.now()).await().indefinitely());
        assertEquals(0, countBySubject("subject-second"));
    }

    @Test
    void failureOnLaterEnrollmentRollsBackEarlierEnrollmentAndManifest() throws Exception {
        seedExisting("subject-conflict");
        var manifest = manifest("nonce-rollback", List.of(
                entry(105, 205, "subject-new-first"),
                entry(106, 206, "subject-conflict")));
        assertThrows(RuntimeException.class, () ->
                adapter.importAtomically(manifest, "e".repeat(64), Instant.now()).await().indefinitely());
        assertEquals(0, countBySubject("subject-new-first"));
        assertEquals(0, countByNonce("production:nonce-rollback"));
        assertEquals(1, countBySubject("subject-conflict"));
    }

    private static PlatformEnrollmentManifest manifest(String nonce,
            List<PlatformEnrollmentManifest.EnrollmentEntry> entries) {
        return new PlatformEnrollmentManifest(1, "bootstrap-key-1", "production", nonce,
                Instant.parse("2026-12-27T00:00:00Z"), Instant.parse("2026-12-29T00:00:00Z"),
                "evidence:manifest-" + nonce, entries);
    }

    private static PlatformEnrollmentManifest.EnrollmentEntry entry(int id, int principal, String subject) {
        return new PlatformEnrollmentManifest.EnrollmentEntry(
                uuid(id), uuid(principal), "https://issuer.example", subject,
                List.of("numou-platform"), "phishing-resistant",
                Instant.parse("2026-12-28T00:00:00Z"), null, "evidence:enrollment-" + id);
    }

    private static UUID uuid(int value) {
        return UUID.fromString("00000000-0000-0000-0000-" + String.format("%012d", value));
    }

    private static void seedExisting(String subject) throws Exception {
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement("""
                INSERT INTO security_platform_principal_enrollment
                (enrollment_id, principal_id, issuer, subject, allowed_audiences,
                 required_authentication_strength, status, effective_at, evidence_ref, created_at, version)
                VALUES (?, ?, 'https://issuer.example', ?, ARRAY['numou-platform'], 'strong',
                        'PENDING', ?, 'evidence:seed', ?, 0)
                """)) {
            ps.setObject(1, uuid(999));
            ps.setObject(2, uuid(998));
            ps.setString(3, subject);
            ps.setTimestamp(4, Timestamp.from(Instant.parse("2026-12-28T00:00:00Z")));
            ps.setTimestamp(5, Timestamp.from(Instant.parse("2026-12-28T00:00:00Z")));
            ps.executeUpdate();
        }
    }

    private static int count(String table) throws Exception {
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement("SELECT count(*) FROM " + table);
             ResultSet rs = ps.executeQuery()) { rs.next(); return rs.getInt(1); }
    }

    private static int countByNonce(String key) throws Exception {
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(
                "SELECT count(*) FROM security_platform_enrollment_manifest_import WHERE idempotency_key = ?")) {
            ps.setString(1, key); try (ResultSet rs = ps.executeQuery()) { rs.next(); return rs.getInt(1); }
        }
    }

    private static int countBySubject(String subject) throws Exception {
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(
                "SELECT count(*) FROM security_platform_principal_enrollment WHERE subject = ?")) {
            ps.setString(1, subject); try (ResultSet rs = ps.executeQuery()) { rs.next(); return rs.getInt(1); }
        }
    }
}
