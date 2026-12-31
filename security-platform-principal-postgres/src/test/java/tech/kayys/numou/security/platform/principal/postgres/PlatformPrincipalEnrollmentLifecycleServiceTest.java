package tech.kayys.numou.security.platform.principal.postgres;

import io.smallrye.mutiny.Uni;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.postgresql.ds.PGSimpleDataSource;
import tech.kayys.numou.security.domain.authorization.AccessDecision;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.spi.context.PlatformAccessRequest;
import tech.kayys.numou.security.spi.context.VerifiedPlatformPrincipalContext;
import tech.kayys.numou.security.spi.port.CurrentPlatformPrincipalContextPort;
import tech.kayys.numou.security.spi.port.PlatformAuthorizationPort;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@Testcontainers(disabledWithoutDocker = true)
class PlatformPrincipalEnrollmentLifecycleServiceTest {
    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");
    private static PGSimpleDataSource dataSource;

    @BeforeAll
    static void setUp() {
        dataSource = new PGSimpleDataSource();
        dataSource.setURL(POSTGRES.getJdbcUrl());
        dataSource.setUser(POSTGRES.getUsername());
        dataSource.setPassword(POSTGRES.getPassword());
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();
    }

    @Test
    void requiresDifferentApproverAndPersistsActivationAtomically() throws Exception {
        UUID enrollmentId = seedEnrollment(3101, 3102, "lifecycle-success");
        UUID requester = uuid(4101);
        UUID approver = uuid(4102);
        var requestService = service(requester, true);
        UUID requestId = requestService.requestTransition(enrollmentId, "ACTIVE", 0,
                "evidence:request", "activate controlled platform identity").await().indefinitely();

        assertThrows(RuntimeException.class, () ->
                requestService.approveRequest(requestId, "evidence:self-approval", "self approve")
                        .await().indefinitely());
        assertEquals("PENDING", status(enrollmentId));
        assertEquals(0, countByRequest(requestId));

        service(approver, true).approveRequest(requestId, "evidence:approval", "independent approval")
                .await().indefinitely();

        assertEquals("ACTIVE", status(enrollmentId));
        assertEquals(1, version(enrollmentId));
        assertEquals(1, countByRequest(requestId));
        assertEquals(2, countEvents(enrollmentId));
        assertEquals(2, countAudit(enrollmentId));
        assertEquals(2, countOutbox(enrollmentId));
    }

    @Test
    void deniedGrantCannotCreateLifecycleRequest() throws Exception {
        UUID enrollmentId = seedEnrollment(3103, 3104, "lifecycle-denied");
        assertThrows(RuntimeException.class, () ->
                service(uuid(4103), false).requestTransition(enrollmentId, "ACTIVE", 0,
                        "evidence:denied", "should be denied").await().indefinitely());
        assertEquals(0, countForEnrollment("security_platform_enrollment_lifecycle_request", enrollmentId));
        assertEquals("PENDING", status(enrollmentId));
    }

    private static PlatformPrincipalEnrollmentLifecycleService service(UUID actorId, boolean allowed) {
        var actor = new VerifiedPlatformPrincipalContext(
                Principal.platform(PrincipalId.of(actorId), "platform-operator"),
                "https://platform-issuer.example", Instant.parse("2026-12-30T00:00:00Z"),
                "auth-evidence:" + actorId);
        CurrentPlatformPrincipalContextPort context = () -> Optional.of(actor);
        PlatformAuthorizationPort authorization = request -> Uni.createFrom().item(
                allowed ? AccessDecision.allow("exact test grant") : AccessDecision.deny("no grant"));
        return new PlatformPrincipalEnrollmentLifecycleService(dataSource, context, authorization);
    }

    private static UUID seedEnrollment(int enrollment, int principal, String subject) throws Exception {
        UUID id = uuid(enrollment);
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement("""
                INSERT INTO security_platform_principal_enrollment
                (enrollment_id, principal_id, issuer, subject, allowed_audiences,
                 required_authentication_strength, status, effective_at, evidence_ref, created_at, version)
                VALUES (?, ?, 'https://issuer.example', ?, ARRAY['numou-platform'], 'phishing-resistant',
                        'PENDING', ?, 'evidence:seed', ?, 0)
                """)) {
            Instant now = Instant.parse("2026-12-30T00:00:00Z");
            ps.setObject(1, id);
            ps.setObject(2, uuid(principal));
            ps.setString(3, subject);
            ps.setTimestamp(4, Timestamp.from(now));
            ps.setTimestamp(5, Timestamp.from(now));
            ps.executeUpdate();
        }
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement("""
                INSERT INTO security_platform_principal_enrollment_event
                (event_id, enrollment_id, sequence, event_type, occurred_at, evidence_ref, reason, aggregate_version)
                VALUES (?, ?, 1, 'REGISTERED', ?, 'evidence:seed', 'seed enrollment', 0)
                """)) {
            ps.setObject(1, UUID.randomUUID());
            ps.setObject(2, id);
            ps.setTimestamp(3, Timestamp.from(Instant.parse("2026-12-30T00:00:00Z")));
            ps.executeUpdate();
        }
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement("""
                INSERT INTO security_platform_principal_enrollment_audit
                (audit_id, enrollment_id, aggregate_version, action, evidence_ref, reason, occurred_at)
                VALUES (?, ?, 0, 'ENROLLMENT_REGISTERED', 'evidence:seed', 'seed enrollment', ?)
                """)) {
            ps.setObject(1, UUID.randomUUID());
            ps.setObject(2, id);
            ps.setTimestamp(3, Timestamp.from(Instant.parse("2026-12-30T00:00:00Z")));
            ps.executeUpdate();
        }
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement("""
                INSERT INTO security_platform_principal_enrollment_outbox
                (event_id, enrollment_id, aggregate_version, event_type, occurred_at)
                VALUES (?, ?, 0, 'REGISTERED', ?)
                """)) {
            ps.setObject(1, UUID.randomUUID());
            ps.setObject(2, id);
            ps.setTimestamp(3, Timestamp.from(Instant.parse("2026-12-30T00:00:00Z")));
            ps.executeUpdate();
        }
        return id;
    }

    private static UUID uuid(int value) {
        return UUID.fromString("00000000-0000-0000-0000-" + String.format("%012d", value));
    }
    private static String status(UUID id) throws Exception {
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(
                "SELECT status FROM security_platform_principal_enrollment WHERE enrollment_id = ?")) {
            ps.setObject(1, id); try (ResultSet rs = ps.executeQuery()) { rs.next(); return rs.getString(1); }
        }
    }
    private static long version(UUID id) throws Exception {
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(
                "SELECT version FROM security_platform_principal_enrollment WHERE enrollment_id = ?")) {
            ps.setObject(1, id); try (ResultSet rs = ps.executeQuery()) { rs.next(); return rs.getLong(1); }
        }
    }
    private static int count(String table) throws Exception {
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement("SELECT count(*) FROM " + table);
             ResultSet rs = ps.executeQuery()) { rs.next(); return rs.getInt(1); }
    }
    private static int countByRequest(UUID requestId) throws Exception {
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(
                "SELECT count(*) FROM security_platform_enrollment_lifecycle_approval WHERE request_id = ?")) {
            ps.setObject(1, requestId); try (ResultSet rs = ps.executeQuery()) { rs.next(); return rs.getInt(1); }
        }
    }
    private static int countForEnrollment(String table, UUID id) throws Exception {
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(
                "SELECT count(*) FROM " + table + " WHERE enrollment_id = ?")) {
            ps.setObject(1, id); try (ResultSet rs = ps.executeQuery()) { rs.next(); return rs.getInt(1); }
        }
    }
    private static int countEvents(UUID id) throws Exception { return countForEnrollment("security_platform_principal_enrollment_event", id); }
    private static int countAudit(UUID id) throws Exception { return countForEnrollment("security_platform_principal_enrollment_audit", id); }
    private static int countOutbox(UUID id) throws Exception { return countForEnrollment("security_platform_principal_enrollment_outbox", id); }
}
