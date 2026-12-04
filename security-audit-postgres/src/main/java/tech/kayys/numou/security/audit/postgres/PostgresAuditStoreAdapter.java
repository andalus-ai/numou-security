package tech.kayys.numou.security.audit.postgres;

import io.smallrye.mutiny.Uni;
import io.smallrye.mutiny.infrastructure.Infrastructure;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tech.kayys.numou.security.domain.audit.AuditEntry;
import tech.kayys.numou.security.spi.port.AuditPort;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * PostgreSQL implementation of the Security capability's append-only AuditPort.
 *
 * <p>Writes are committed atomically for appendAll. Reads rely on PostgreSQL RLS
 * and the connection's trusted {@code app.tenant_id} setting; callers must use
 * the platform's tenant-scoped datasource/connection integration.</p>
 */
@ApplicationScoped
public class PostgresAuditStoreAdapter implements AuditPort {

    static final String INSERT = """
            INSERT INTO platform_audit
                (tenant_id, actor, action, resource, resource_id, occurred_at, correlation_id, changes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """;

    static final String BY_RESOURCE = """
            SELECT actor, tenant_id, action, resource, resource_id, occurred_at, correlation_id, changes
            FROM platform_audit
            WHERE resource = ? AND resource_id = ?
            ORDER BY audit_id
            """;

    private final DataSource dataSource;

    @Inject
    public PostgresAuditStoreAdapter(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource is required");
    }

    @Override
    public Uni<Void> append(AuditEntry entry) {
        Objects.requireNonNull(entry, "entry");
        return appendAll(List.of(entry));
    }

    @Override
    public Uni<Void> appendAll(List<AuditEntry> entries) {
        Objects.requireNonNull(entries, "entries");
        if (entries.isEmpty()) {
            return Uni.createFrom().voidItem();
        }
        List<AuditEntry> snapshot = List.copyOf(entries);
        return Uni.createFrom().item(() -> {
            appendAllBlocking(snapshot);
            return (Void) null;
        }).runSubscriptionOn(Infrastructure.getDefaultWorkerPool());
    }

    @Override
    public Uni<List<AuditEntry>> findByResource(String resource, String resourceId) {
        Objects.requireNonNull(resource, "resource");
        String normalizedResourceId = resourceId == null ? "" : resourceId;
        return Uni.createFrom().item(() -> findByResourceBlocking(resource, normalizedResourceId))
                .runSubscriptionOn(Infrastructure.getDefaultWorkerPool());
    }

    private void appendAllBlocking(List<AuditEntry> entries) {
        try (Connection connection = dataSource.getConnection()) {
            boolean previousAutoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try (PreparedStatement statement = connection.prepareStatement(INSERT)) {
                for (AuditEntry entry : entries) {
                    statement.setObject(1, UUID.fromString(entry.tenant()));
                    statement.setString(2, entry.actor());
                    statement.setString(3, entry.action());
                    statement.setString(4, entry.resource());
                    statement.setString(5, entry.resourceId());
                    statement.setObject(6, OffsetDateTime.ofInstant(Instant.parse(entry.timestamp()), ZoneOffset.UTC));
                    statement.setString(7, entry.correlationId());
                    statement.setString(8, entry.changes());
                    statement.addBatch();
                }
                statement.executeBatch();
                connection.commit();
            } catch (SQLException | RuntimeException failure) {
                rollback(connection, failure);
                throw failure;
            } finally {
                connection.setAutoCommit(previousAutoCommit);
            }
        } catch (SQLException | RuntimeException failure) {
            throw new AuditPersistenceException("Unable to append business audit entries", failure);
        }
    }

    private List<AuditEntry> findByResourceBlocking(String resource, String resourceId) {
        try (Connection connection = dataSource.getConnection();
             PreparedStatement statement = connection.prepareStatement(BY_RESOURCE)) {
            statement.setString(1, resource);
            statement.setString(2, resourceId);
            try (ResultSet rows = statement.executeQuery()) {
                List<AuditEntry> entries = new ArrayList<>();
                while (rows.next()) {
                    entries.add(new AuditEntry(
                            rows.getString("actor"),
                            rows.getObject("tenant_id", UUID.class).toString(),
                            rows.getString("action"),
                            rows.getString("resource"),
                            rows.getString("resource_id"),
                            rows.getObject("occurred_at", OffsetDateTime.class).toInstant().toString(),
                            rows.getString("correlation_id"),
                            rows.getString("changes")));
                }
                return List.copyOf(entries);
            }
        } catch (SQLException failure) {
            throw new AuditPersistenceException("Unable to read business audit entries", failure);
        }
    }

    private static void rollback(Connection connection, Throwable failure) {
        try {
            connection.rollback();
        } catch (SQLException rollbackFailure) {
            failure.addSuppressed(rollbackFailure);
        }
    }
}
