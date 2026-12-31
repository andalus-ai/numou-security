package tech.kayys.numou.security.platform.principal.postgres;

import io.smallrye.mutiny.Uni;
import io.smallrye.mutiny.infrastructure.Infrastructure;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tech.kayys.numou.security.spi.context.PlatformAccessRequest;
import tech.kayys.numou.security.spi.context.VerifiedPlatformPrincipalContext;
import tech.kayys.numou.security.spi.port.CurrentPlatformPrincipalContextPort;
import tech.kayys.numou.security.spi.port.PlatformAuthorizationPort;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Two-person lifecycle control. Every mutation requires an exact PlatformGrant
 * and independently authenticated platform actors; requester and approver differ.
 */
@ApplicationScoped
public class PlatformPrincipalEnrollmentLifecycleService {
    private static final String RESOURCE_TYPE = "PLATFORM_PRINCIPAL_ENROLLMENT";
    private final DataSource dataSource;
    private final CurrentPlatformPrincipalContextPort currentActor;
    private final PlatformAuthorizationPort authorization;
    private final Clock clock;

    @Inject
    public PlatformPrincipalEnrollmentLifecycleService(
            DataSource dataSource,
            CurrentPlatformPrincipalContextPort currentActor,
            PlatformAuthorizationPort authorization) {
        this(dataSource, currentActor, authorization, Clock.systemUTC());
    }

    PlatformPrincipalEnrollmentLifecycleService(
            DataSource dataSource,
            CurrentPlatformPrincipalContextPort currentActor,
            PlatformAuthorizationPort authorization,
            Clock clock) {
        this.dataSource = Objects.requireNonNull(dataSource);
        this.currentActor = Objects.requireNonNull(currentActor);
        this.authorization = Objects.requireNonNull(authorization);
        this.clock = Objects.requireNonNull(clock);
    }

    public Uni<UUID> requestTransition(
            UUID enrollmentId, String targetStatus, long expectedVersion,
            String evidenceRef, String reason) {
        validateCommand(enrollmentId, targetStatus, expectedVersion, evidenceRef, reason);
        VerifiedPlatformPrincipalContext actor = currentActor.require();
        return authorization.authorize(new PlatformAccessRequest(
                        "platform.enrollment.lifecycle.request", RESOURCE_TYPE, enrollmentId.toString()))
                .onItem().transformToUni(decision -> {
                    if (!decision.allowed()) {
                        return Uni.createFrom().failure(new SecurityException("Platform enrollment lifecycle request denied"));
                    }
                    return Uni.createFrom().item(() -> request(actor, enrollmentId, targetStatus,
                                    expectedVersion, evidenceRef, reason, clock.instant()))
                            .runSubscriptionOn(Infrastructure.getDefaultWorkerPool());
                });
    }

    public Uni<Void> approveRequest(UUID requestId, String evidenceRef, String reason) {
        if (requestId == null) throw new IllegalArgumentException("requestId is required");
        required(evidenceRef, "evidenceRef");
        required(reason, "reason");
        VerifiedPlatformPrincipalContext actor = currentActor.require();
        return authorization.authorize(new PlatformAccessRequest(
                        "platform.enrollment.lifecycle.approve", "PLATFORM_ENROLLMENT_LIFECYCLE_REQUEST",
                        requestId.toString()))
                .onItem().transformToUni(decision -> {
                    if (!decision.allowed()) {
                        return Uni.createFrom().failure(new SecurityException("Platform enrollment lifecycle approval denied"));
                    }
                    return Uni.createFrom().voidItem()
                            .invoke(() -> approve(actor, requestId, evidenceRef, reason, clock.instant()))
                            .runSubscriptionOn(Infrastructure.getDefaultWorkerPool());
                });
    }

    private UUID request(VerifiedPlatformPrincipalContext actor, UUID enrollmentId, String target,
                         long expectedVersion, String evidence, String reason, Instant at) {
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false);
            try {
                EnrollmentHead head = lockEnrollment(c, enrollmentId);
                if (head.version() != expectedVersion) throw new IllegalStateException("stale enrollment version");
                if (!allowedTransition(head.status(), target)) throw new IllegalStateException("invalid enrollment lifecycle transition");
                if (hasOpenRequest(c, enrollmentId)) throw new IllegalStateException("an enrollment lifecycle request is already awaiting approval");
                UUID requestId = UUID.randomUUID();
                String sql = """
                        INSERT INTO security_platform_enrollment_lifecycle_request
                        (request_id, enrollment_id, requested_transition, expected_version,
                         requester_principal_id, requester_issuer, requester_authenticated_at,
                         requester_authentication_evidence_ref, evidence_ref, reason, requested_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """;
                try (PreparedStatement ps = c.prepareStatement(sql)) {
                    ps.setObject(1, requestId);
                    ps.setObject(2, enrollmentId);
                    ps.setString(3, target);
                    ps.setLong(4, expectedVersion);
                    ps.setObject(5, actor.principal().id().value());
                    ps.setString(6, actor.issuer());
                    ps.setTimestamp(7, Timestamp.from(actor.authenticatedAt()));
                    ps.setString(8, actor.authenticationEvidenceRef());
                    ps.setString(9, evidence);
                    ps.setString(10, reason);
                    ps.setTimestamp(11, Timestamp.from(at));
                    ps.executeUpdate();
                }
                c.commit();
                return requestId;
            } catch (Exception failure) {
                rollback(c, failure);
                throw propagate("Unable to request platform enrollment lifecycle transition", failure);
            }
        } catch (SQLException failure) {
            throw new IllegalStateException("Unable to persist platform enrollment lifecycle request", failure);
        }
    }

    private void approve(VerifiedPlatformPrincipalContext actor, UUID requestId,
                         String evidence, String reason, Instant at) {
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false);
            try {
                LifecycleRequest request = lockRequest(c, requestId);
                UUID approverId = actor.principal().id().value();
                if (request.requesterId().equals(approverId)) {
                    throw new SecurityException("requester cannot approve their own lifecycle request");
                }
                if (hasDecision(c, requestId)) throw new IllegalStateException("lifecycle request already has a decision");
                EnrollmentHead head = lockEnrollment(c, request.enrollmentId());
                if (head.version() != request.expectedVersion()) throw new IllegalStateException("enrollment changed after request");
                if (!allowedTransition(head.status(), request.targetStatus())) throw new IllegalStateException("requested lifecycle transition is no longer valid");

                insertApproval(c, requestId, actor, evidence, reason, at);
                updateEnrollment(c, request.enrollmentId(), request.expectedVersion(), request.targetStatus());
                long nextVersion = Math.addExact(request.expectedVersion(), 1);
                String eventType = eventType(request.targetStatus());
                insertLifecycleEvent(c, request, actor, evidence, reason, at, nextVersion, eventType);
                insertAudit(c, request, actor, evidence, reason, at, nextVersion, eventType);
                insertOutbox(c, request.enrollmentId(), at, nextVersion, eventType);
                c.commit();
            } catch (Exception failure) {
                rollback(c, failure);
                throw propagate("Unable to approve platform enrollment lifecycle transition", failure);
            }
        } catch (SQLException failure) {
            throw new IllegalStateException("Unable to persist platform enrollment lifecycle approval", failure);
        }
    }

    private static EnrollmentHead lockEnrollment(Connection c, UUID id) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "SELECT status, version FROM security_platform_principal_enrollment WHERE enrollment_id = ? FOR UPDATE")) {
            ps.setObject(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) throw new IllegalArgumentException("unknown platform enrollment");
                return new EnrollmentHead(rs.getString(1), rs.getLong(2));
            }
        }
    }

    private static LifecycleRequest lockRequest(Connection c, UUID id) throws SQLException {
        String sql = """
                SELECT enrollment_id, requested_transition, expected_version, requester_principal_id
                FROM security_platform_enrollment_lifecycle_request WHERE request_id = ? FOR UPDATE
                """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setObject(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) throw new IllegalArgumentException("unknown lifecycle request");
                return new LifecycleRequest(rs.getObject(1, UUID.class), rs.getString(2),
                        rs.getLong(3), rs.getObject(4, UUID.class));
            }
        }
    }

    private static boolean hasOpenRequest(Connection c, UUID enrollmentId) throws SQLException {
        String sql = """
                SELECT 1 FROM security_platform_enrollment_lifecycle_request r
                LEFT JOIN security_platform_enrollment_lifecycle_approval a ON a.request_id = r.request_id
                WHERE r.enrollment_id = ? AND a.request_id IS NULL LIMIT 1
                """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setObject(1, enrollmentId);
            try (ResultSet rs = ps.executeQuery()) { return rs.next(); }
        }
    }

    private static boolean hasDecision(Connection c, UUID requestId) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "SELECT 1 FROM security_platform_enrollment_lifecycle_approval WHERE request_id = ?")) {
            ps.setObject(1, requestId);
            try (ResultSet rs = ps.executeQuery()) { return rs.next(); }
        }
    }

    private static void insertApproval(Connection c, UUID requestId, VerifiedPlatformPrincipalContext actor,
                                       String evidence, String reason, Instant at) throws SQLException {
        String sql = """
                INSERT INTO security_platform_enrollment_lifecycle_approval
                (approval_id, request_id, decision, approver_principal_id, approver_issuer,
                 approver_authenticated_at, approver_authentication_evidence_ref,
                 evidence_ref, reason, decided_at)
                VALUES (?, ?, 'APPROVED', ?, ?, ?, ?, ?, ?, ?)
                """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setObject(1, UUID.randomUUID());
            ps.setObject(2, requestId);
            ps.setObject(3, UUID.fromString(actor.principal().id().toString()));
            ps.setString(4, actor.issuer());
            ps.setTimestamp(5, Timestamp.from(actor.authenticatedAt()));
            ps.setString(6, actor.authenticationEvidenceRef());
            ps.setString(7, evidence);
            ps.setString(8, reason);
            ps.setTimestamp(9, Timestamp.from(at));
            ps.executeUpdate();
        }
    }

    private static void updateEnrollment(Connection c, UUID id, long version, String target) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("""
                UPDATE security_platform_principal_enrollment
                SET status = ?, version = version + 1
                WHERE enrollment_id = ? AND version = ?
                """)) {
            ps.setString(1, target);
            ps.setObject(2, id);
            ps.setLong(3, version);
            if (ps.executeUpdate() != 1) throw new IllegalStateException("concurrent enrollment lifecycle update");
        }
    }

    private static void insertLifecycleEvent(Connection c, LifecycleRequest request,
            VerifiedPlatformPrincipalContext actor, String evidence, String reason,
            Instant at, long version, String target) throws SQLException {
        String sql = """
                INSERT INTO security_platform_principal_enrollment_event
                (event_id, enrollment_id, sequence, event_type, occurred_at, actor_principal_id,
                 actor_issuer, actor_authenticated_at, actor_evidence_ref, evidence_ref, reason, aggregate_version)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setObject(1, UUID.randomUUID());
            ps.setObject(2, request.enrollmentId());
            ps.setLong(3, version + 1);
            ps.setString(4, eventType(target));
            ps.setTimestamp(5, Timestamp.from(at));
            ps.setObject(6, UUID.fromString(actor.principal().id().toString()));
            ps.setString(7, actor.issuer());
            ps.setTimestamp(8, Timestamp.from(actor.authenticatedAt()));
            ps.setString(9, actor.authenticationEvidenceRef());
            ps.setString(10, evidence);
            ps.setString(11, reason + " (request " + request.requesterId() + ")");
            ps.setLong(12, version);
            ps.executeUpdate();
        }
    }

    private static void insertAudit(Connection c, LifecycleRequest request,
            VerifiedPlatformPrincipalContext actor, String evidence, String reason,
            Instant at, long version, String target) throws SQLException {
        String sql = """
                INSERT INTO security_platform_principal_enrollment_audit
                (audit_id, enrollment_id, aggregate_version, action, actor_principal_id,
                 actor_issuer, actor_authenticated_at, actor_evidence_ref, evidence_ref, reason, occurred_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setObject(1, UUID.randomUUID());
            ps.setObject(2, request.enrollmentId());
            ps.setLong(3, version);
            ps.setString(4, "ENROLLMENT_" + eventType(target));
            ps.setObject(5, UUID.fromString(actor.principal().id().toString()));
            ps.setString(6, actor.issuer());
            ps.setTimestamp(7, Timestamp.from(actor.authenticatedAt()));
            ps.setString(8, actor.authenticationEvidenceRef());
            ps.setString(9, evidence);
            ps.setString(10, reason);
            ps.setTimestamp(11, Timestamp.from(at));
            ps.executeUpdate();
        }
    }

    private static void insertOutbox(Connection c, UUID enrollmentId, Instant at,
                                     long version, String target) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("""
                INSERT INTO security_platform_principal_enrollment_outbox
                (event_id, enrollment_id, aggregate_version, event_type, occurred_at)
                VALUES (?, ?, ?, ?, ?)
                """)) {
            ps.setObject(1, UUID.randomUUID());
            ps.setObject(2, enrollmentId);
            ps.setLong(3, version);
            ps.setString(4, target);
            ps.setTimestamp(5, Timestamp.from(at));
            ps.executeUpdate();
        }
    }

    private static String eventType(String target) {
        return "ACTIVE".equals(target) ? "ACTIVATED" : target;
    }

    private static boolean allowedTransition(String from, String to) {
        return switch (from) {
            case "PENDING" -> "ACTIVE".equals(to) || "SUSPENDED".equals(to) || "REVOKED".equals(to);
            case "ACTIVE" -> "SUSPENDED".equals(to) || "REVOKED".equals(to);
            case "SUSPENDED" -> "ACTIVE".equals(to) || "REVOKED".equals(to);
            default -> false;
        };
    }

    private static void validateCommand(UUID id, String target, long version, String evidence, String reason) {
        if (id == null) throw new IllegalArgumentException("enrollmentId is required");
        if (version < 0) throw new IllegalArgumentException("expectedVersion cannot be negative");
        if (!"ACTIVE".equals(target) && !"SUSPENDED".equals(target) && !"REVOKED".equals(target))
            throw new IllegalArgumentException("unsupported lifecycle target");
        required(evidence, "evidenceRef");
        required(reason, "reason");
    }

    private static String required(String value, String name) {
        Objects.requireNonNull(value, name + " is required");
        if (value.isBlank()) throw new IllegalArgumentException(name + " cannot be blank");
        return value;
    }

    private static void rollback(Connection c, Exception failure) {
        try { c.rollback(); } catch (SQLException rollbackFailure) { failure.addSuppressed(rollbackFailure); }
    }

    private static RuntimeException propagate(String message, Exception failure) {
        return failure instanceof RuntimeException runtime ? runtime : new IllegalStateException(message, failure);
    }

    private record EnrollmentHead(String status, long version) {}
    private record LifecycleRequest(UUID enrollmentId, String targetStatus, long expectedVersion, UUID requesterId) {}
}
