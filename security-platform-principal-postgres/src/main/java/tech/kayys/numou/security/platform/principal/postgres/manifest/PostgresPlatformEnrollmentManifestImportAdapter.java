package tech.kayys.numou.security.platform.principal.postgres.manifest;

import io.smallrye.mutiny.Uni;
import io.smallrye.mutiny.infrastructure.Infrastructure;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/** Inserts a complete signed manifest atomically; exact replay is a no-op. */
@ApplicationScoped
public class PostgresPlatformEnrollmentManifestImportAdapter implements PlatformEnrollmentManifestImportPort {
    private final DataSource dataSource;

    @Inject
    public PostgresPlatformEnrollmentManifestImportAdapter(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource is required");
    }

    @Override
    public Uni<ImportResult> importAtomically(PlatformEnrollmentManifest manifest, String sha256,
                                              Instant importedAt) {
        return Uni.createFrom().item(() -> importTransaction(manifest, sha256, importedAt))
                .runSubscriptionOn(Infrastructure.getDefaultWorkerPool());
    }

    private ImportResult importTransaction(PlatformEnrollmentManifest manifest, String sha256,
                                           Instant importedAt) {
        String idempotencyKey = manifest.targetEnvironment() + ":" + manifest.nonce();
        try (Connection connection = dataSource.getConnection()) {
            connection.setAutoCommit(false);
            try {
                UUID importId = UUID.randomUUID();
                boolean inserted = insertManifest(connection, importId, idempotencyKey, sha256, manifest, importedAt);
                if (!inserted) {
                    String existingDigest = existingDigest(connection, idempotencyKey);
                    if (!sha256.equals(existingDigest)) {
                        throw new SecurityException("manifest nonce was already used with a different digest");
                    }
                    connection.commit();
                    return ImportResult.IDENTICAL_REPLAY;
                }

                for (PlatformEnrollmentManifest.EnrollmentEntry entry : manifest.enrollments()) {
                    insertEnrollment(connection, entry, importedAt);
                    insertLifecycleEvent(connection, entry, manifest, importedAt);
                    insertAudit(connection, entry, manifest, importedAt);
                    insertOutbox(connection, entry, importedAt);
                }
                updateImportedCount(connection, importId, manifest.enrollments().size());
                connection.commit();
                return ImportResult.IMPORTED;
            } catch (Exception failure) {
                try { connection.rollback(); } catch (SQLException rollbackFailure) { failure.addSuppressed(rollbackFailure); }
                if (failure instanceof RuntimeException runtime) throw runtime;
                throw new IllegalStateException("Platform enrollment manifest transaction failed", failure);
            }
        } catch (SQLException exception) {
            if ("23505".equals(exception.getSQLState())) {
                throw new SecurityException("manifest digest, issuer/subject or principal binding already exists", exception);
            }
            throw new IllegalStateException("Unable to persist platform enrollment manifest", exception);
        }
    }

    private boolean insertManifest(Connection c, UUID id, String idempotencyKey, String digest,
                                   PlatformEnrollmentManifest m, Instant at) throws SQLException {
        String sql = """
                INSERT INTO security_platform_enrollment_manifest_import
                (import_id, idempotency_key, manifest_sha256, signer_key_id, target_environment,
                 imported_at, evidence_ref, imported_enrollment_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                ON CONFLICT (idempotency_key) DO NOTHING
                RETURNING import_id
                """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setObject(1, id);
            ps.setString(2, idempotencyKey);
            ps.setString(3, digest);
            ps.setString(4, m.keyId());
            ps.setString(5, m.targetEnvironment());
            ps.setTimestamp(6, Timestamp.from(at));
            ps.setString(7, m.evidenceRef());
            try (ResultSet rs = ps.executeQuery()) { return rs.next(); }
        }
    }

    private String existingDigest(Connection c, String key) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "SELECT manifest_sha256 FROM security_platform_enrollment_manifest_import WHERE idempotency_key = ? FOR SHARE")) {
            ps.setString(1, key);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) throw new IllegalStateException("idempotency record disappeared");
                return rs.getString(1);
            }
        }
    }

    private void insertEnrollment(Connection c, PlatformEnrollmentManifest.EnrollmentEntry e,
                                  Instant at) throws SQLException {
        String sql = """
                INSERT INTO security_platform_principal_enrollment
                (enrollment_id, principal_id, issuer, subject, allowed_audiences,
                 required_authentication_strength, status, effective_at, expires_at,
                 evidence_ref, created_at, version)
                VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, ?, 0)
                """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setObject(1, e.enrollmentId());
            ps.setObject(2, e.principalId());
            ps.setString(3, e.issuer());
            ps.setString(4, e.subject());
            ps.setArray(5, c.createArrayOf("text", e.allowedAudiences().toArray(String[]::new)));
            ps.setString(6, e.requiredAuthenticationStrength());
            ps.setTimestamp(7, Timestamp.from(e.effectiveAt()));
            ps.setTimestamp(8, e.expiresAt() == null ? null : Timestamp.from(e.expiresAt()));
            ps.setString(9, e.evidenceRef());
            ps.setTimestamp(10, Timestamp.from(at));
            ps.executeUpdate();
        }
    }

    private void insertLifecycleEvent(Connection c, PlatformEnrollmentManifest.EnrollmentEntry e,
                                      PlatformEnrollmentManifest m, Instant at) throws SQLException {
        String sql = """
                INSERT INTO security_platform_principal_enrollment_event
                (event_id, enrollment_id, sequence, event_type, occurred_at, evidence_ref,
                 reason, aggregate_version)
                VALUES (?, ?, 1, 'REGISTERED', ?, ?, ?, 0)
                """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setObject(1, UUID.randomUUID());
            ps.setObject(2, e.enrollmentId());
            ps.setTimestamp(3, Timestamp.from(at));
            ps.setString(4, m.evidenceRef());
            ps.setString(5, "Imported from verified signed platform enrollment manifest");
            ps.executeUpdate();
        }
    }

    private void insertAudit(Connection c, PlatformEnrollmentManifest.EnrollmentEntry e,
                             PlatformEnrollmentManifest m, Instant at) throws SQLException {
        String sql = """
                INSERT INTO security_platform_principal_enrollment_audit
                (audit_id, enrollment_id, aggregate_version, action, evidence_ref, reason, occurred_at)
                VALUES (?, ?, 0, 'ENROLLMENT_REGISTERED', ?, ?, ?)
                """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setObject(1, UUID.randomUUID());
            ps.setObject(2, e.enrollmentId());
            ps.setString(3, m.evidenceRef());
            ps.setString(4, "Verified offline manifest signer " + m.keyId());
            ps.setTimestamp(5, Timestamp.from(at));
            ps.executeUpdate();
        }
    }

    private void insertOutbox(Connection c, PlatformEnrollmentManifest.EnrollmentEntry e,
                              Instant at) throws SQLException {
        String sql = """
                INSERT INTO security_platform_principal_enrollment_outbox
                (event_id, enrollment_id, aggregate_version, event_type, occurred_at)
                VALUES (?, ?, 0, 'REGISTERED', ?)
                """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setObject(1, UUID.randomUUID());
            ps.setObject(2, e.enrollmentId());
            ps.setTimestamp(3, Timestamp.from(at));
            ps.executeUpdate();
        }
    }

    private void updateImportedCount(Connection c, UUID importId, int count) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "UPDATE security_platform_enrollment_manifest_import SET imported_enrollment_count = ? WHERE import_id = ?")) {
            ps.setInt(1, count);
            ps.setObject(2, importId);
            if (ps.executeUpdate() != 1) throw new IllegalStateException("manifest import row missing");
        }
    }
}
