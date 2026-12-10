package tech.kayys.numou.security.vault.postgres;

import io.smallrye.mutiny.Uni;
import io.smallrye.mutiny.infrastructure.Infrastructure;
import tech.kayys.numou.security.vault.spi.VaultPolicyDecisionAudit;
import tech.kayys.numou.security.vault.spi.VaultPolicyDecisionAuditPort;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.Objects;

/** Durable, append-only PostgreSQL policy decision audit adapter. */
public final class PostgresVaultPolicyDecisionAuditAdapter implements VaultPolicyDecisionAuditPort {
    private final DataSource dataSource;

    public PostgresVaultPolicyDecisionAuditAdapter(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource is required");
    }

    @Override
    public Uni<Void> append(VaultPolicyDecisionAudit audit) {
        Objects.requireNonNull(audit, "audit is required");
        return Uni.createFrom().item(() -> {
            var decision = audit.decision();
            try (Connection connection = dataSource.getConnection();
                 PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO vault_policy_decision_audit
                        (event_id, tenant_id, policy_revision, subject_reference, vault_id, secret_id,
                         operation, effect, matched_rule_id, reason_code, correlation_id, evaluated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (event_id) DO NOTHING
                    """)) {
                statement.setObject(1, audit.eventId());
                statement.setObject(2, decision.tenantId());
                statement.setLong(3, decision.policyVersion());
                statement.setString(4, audit.subjectReference());
                statement.setObject(5, audit.vaultId().value());
                statement.setObject(6, audit.secretId().value());
                statement.setString(7, decision.operation().name());
                statement.setString(8, decision.effect().name());
                if (decision.matchedRuleId().isPresent())
                    statement.setObject(9, decision.matchedRuleId().orElseThrow());
                else statement.setNull(9, java.sql.Types.OTHER);
                statement.setString(10, decision.reasonCode());
                if (audit.correlationId() == null) statement.setNull(11, java.sql.Types.VARCHAR);
                else statement.setString(11, audit.correlationId());
                statement.setTimestamp(12, Timestamp.from(decision.evaluatedAt()));
                if (statement.executeUpdate() == 0 && !sameEvent(connection, audit, decision)) {
                    throw new SQLException("eventId already exists with a different decision audit payload");
                }
                return (Void) null;
            } catch (SQLException failure) {
                throw new VaultPersistenceException("Unable to persist vault policy decision audit", failure);
            }
        }).runSubscriptionOn(Infrastructure.getDefaultWorkerPool());
    }

    /**
     * Treat a replay with the same event ID and identical immutable payload as
     * successful. Reusing an event ID for different evidence is a hard failure.
     */
    private static boolean sameEvent(Connection connection, VaultPolicyDecisionAudit audit,
                                     tech.kayys.numou.security.vault.domain.VaultPolicyDecision decision)
            throws SQLException {
        try (PreparedStatement existing = connection.prepareStatement("""
                SELECT 1
                FROM vault_policy_decision_audit
                WHERE event_id = ?
                  AND tenant_id = ?
                  AND policy_revision = ?
                  AND subject_reference = ?
                  AND vault_id = ?
                  AND secret_id = ?
                  AND operation = ?
                  AND effect = ?
                  AND matched_rule_id IS NOT DISTINCT FROM ?
                  AND reason_code = ?
                  AND correlation_id IS NOT DISTINCT FROM ?
                  AND date_trunc('microseconds', evaluated_at) = date_trunc('microseconds', ?)
                """)) {
            existing.setObject(1, audit.eventId());
            existing.setObject(2, decision.tenantId());
            existing.setLong(3, decision.policyVersion());
            existing.setString(4, audit.subjectReference());
            existing.setObject(5, audit.vaultId().value());
            existing.setObject(6, audit.secretId().value());
            existing.setString(7, decision.operation().name());
            existing.setString(8, decision.effect().name());
            if (decision.matchedRuleId().isPresent())
                existing.setObject(9, decision.matchedRuleId().orElseThrow());
            else existing.setNull(9, java.sql.Types.OTHER);
            existing.setString(10, decision.reasonCode());
            if (audit.correlationId() == null) existing.setNull(11, java.sql.Types.VARCHAR);
            else existing.setString(11, audit.correlationId());
            existing.setTimestamp(12, Timestamp.from(decision.evaluatedAt()));
            try (var result = existing.executeQuery()) {
                return result.next();
            }
        }
    }
}
