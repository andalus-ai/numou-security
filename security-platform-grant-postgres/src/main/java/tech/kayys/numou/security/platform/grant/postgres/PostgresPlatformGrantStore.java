package tech.kayys.numou.security.platform.grant.postgres;

import io.smallrye.mutiny.Uni;
import io.smallrye.mutiny.infrastructure.Infrastructure;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tech.kayys.numou.security.domain.authorization.PlatformGrant;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.spi.context.VerifiedPlatformPrincipalContext;
import tech.kayys.numou.security.spi.port.CurrentPlatformPrincipalContextPort;
import tech.kayys.numou.security.spi.port.PlatformGrantStorePort;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * PostgreSQL implementation for global platform grants.
 *
 * <p>Every mutation derives its actor from the trusted platform context port.
 * Authorization reads hold FOR SHARE locks until transaction completion so a
 * concurrent revocation has a well-defined serialization order.</p>
 */
@ApplicationScoped
public class PostgresPlatformGrantStore implements PlatformGrantStorePort {
    private final DataSource dataSource;
    private final CurrentPlatformPrincipalContextPort currentActor;
    private final Clock clock;

    @Inject
    public PostgresPlatformGrantStore(
            DataSource dataSource,
            CurrentPlatformPrincipalContextPort currentActor) {
        this(dataSource, currentActor, Clock.systemUTC());
    }

    PostgresPlatformGrantStore(
            DataSource dataSource,
            CurrentPlatformPrincipalContextPort currentActor,
            Clock clock) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource is required");
        this.currentActor = Objects.requireNonNull(currentActor, "currentActor is required");
        this.clock = Objects.requireNonNull(clock, "clock is required");
    }

    @Override
    public Uni<List<PlatformGrant>> findApplicable(
            PrincipalId principalId, String permission, String resourceType, String resourceId, Instant at) {
        Objects.requireNonNull(principalId, "principalId is required");
        String checkedPermission = required(permission, "permission");
        String checkedResourceType = required(resourceType, "resourceType");
        String checkedResourceId = required(resourceId, "resourceId");
        Objects.requireNonNull(at, "at is required");

        return blocking(() -> inTransaction(connection -> {
            String sql = """
                    SELECT grant_id, principal_id, permission, resource_type, resource_id,
                           valid_from, valid_until, revoked_at, version
                    FROM security_platform_grant
                    WHERE principal_id = ?
                      AND permission = ?
                      AND resource_type = ?
                      AND resource_id = ?
                      AND revoked_at IS NULL
                      AND valid_from <= ?
                      AND (valid_until IS NULL OR valid_until > ?)
                    ORDER BY grant_id
                    FOR SHARE
                    """;
            List<PlatformGrant> grants = new ArrayList<>();
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setObject(1, principalId.value());
                statement.setString(2, checkedPermission);
                statement.setString(3, checkedResourceType);
                statement.setString(4, checkedResourceId);
                statement.setTimestamp(5, Timestamp.from(at));
                statement.setTimestamp(6, Timestamp.from(at));
                try (ResultSet rows = statement.executeQuery()) {
                    while (rows.next()) grants.add(mapGrant(rows));
                }
            }
            return List.copyOf(grants);
        }));
    }

    @Override
    public Uni<Void> create(PlatformGrant grant, String reason) {
        Objects.requireNonNull(grant, "grant is required");
        String checkedReason = required(reason, "reason");
        if (grant.version() != 0 || grant.revokedAt() != null) {
            return Uni.createFrom().failure(new IllegalArgumentException(
                    "a new platform grant must be unrevoked and start at version zero"));
        }

        return blocking(() -> {
            VerifiedPlatformPrincipalContext actor = requireActor();
            Instant now = clock.instant();
            return inTransaction(connection -> {
                String insert = """
                        INSERT INTO security_platform_grant
                        (grant_id, principal_id, permission, resource_type, resource_id,
                         valid_from, valid_until, revoked_at, version, created_at,
                         created_by_principal_id, created_by_issuer, created_by_authenticated_at,
                         created_by_evidence_ref, creation_reason)
                        VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?, ?, ?, ?, ?)
                        """;
                try (PreparedStatement statement = connection.prepareStatement(insert)) {
                    statement.setObject(1, grant.id());
                    statement.setObject(2, grant.principalId().value());
                    statement.setString(3, grant.permission());
                    statement.setString(4, grant.resourceType());
                    statement.setString(5, grant.resourceId());
                    statement.setTimestamp(6, Timestamp.from(grant.validFrom()));
                    statement.setTimestamp(7, timestamp(grant.validUntil()));
                    statement.setTimestamp(8, Timestamp.from(now));
                    statement.setObject(9, actor.principal().id().value());
                    statement.setString(10, actor.issuer());
                    statement.setTimestamp(11, Timestamp.from(actor.authenticatedAt()));
                    statement.setString(12, actor.authenticationEvidenceRef());
                    statement.setString(13, checkedReason);
                    statement.executeUpdate();
                }
                appendEvent(connection, grant.id(), 1, "GRANTED", now, actor, checkedReason, 0);
                return null;
            });
        });
    }

    @Override
    public Uni<Boolean> revoke(UUID grantId, long expectedVersion, String reason) {
        Objects.requireNonNull(grantId, "grantId is required");
        String checkedReason = required(reason, "reason");
        if (expectedVersion != 0) {
            return Uni.createFrom().failure(new IllegalArgumentException(
                    "this schema version supports one revocation from grant version zero"));
        }

        return blocking(() -> {
            VerifiedPlatformPrincipalContext actor = requireActor();
            Instant now = clock.instant();
            return inTransaction(connection -> {
                String update = """
                        UPDATE security_platform_grant
                        SET revoked_at = ?, version = version + 1
                        WHERE grant_id = ? AND version = ? AND revoked_at IS NULL
                        RETURNING version
                        """;
                long newVersion;
                try (PreparedStatement statement = connection.prepareStatement(update)) {
                    statement.setTimestamp(1, Timestamp.from(now));
                    statement.setObject(2, grantId);
                    statement.setLong(3, expectedVersion);
                    try (ResultSet rows = statement.executeQuery()) {
                        if (!rows.next()) return false;
                        newVersion = rows.getLong("version");
                    }
                }
                appendEvent(connection, grantId, 2, "REVOKED", now, actor, checkedReason, newVersion);
                return true;
            });
        });
    }

    private VerifiedPlatformPrincipalContext requireActor() {
        VerifiedPlatformPrincipalContext context = currentActor.require();
        if (!context.principal().isPlatformPrincipal()) {
            throw new SecurityException("platform grant mutation requires a verified PLATFORM principal");
        }
        return context;
    }

    private static void appendEvent(
            Connection connection,
            UUID grantId,
            long sequence,
            String eventType,
            Instant occurredAt,
            VerifiedPlatformPrincipalContext actor,
            String reason,
            long grantVersion) throws SQLException {
        String sql = """
                INSERT INTO security_platform_grant_event
                (event_id, grant_id, sequence, event_type, occurred_at,
                 actor_principal_id, actor_issuer, actor_authenticated_at,
                 actor_evidence_ref, reason, grant_version)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setObject(1, UUID.randomUUID());
            statement.setObject(2, grantId);
            statement.setLong(3, sequence);
            statement.setString(4, eventType);
            statement.setTimestamp(5, Timestamp.from(occurredAt));
            statement.setObject(6, actor.principal().id().value());
            statement.setString(7, actor.issuer());
            statement.setTimestamp(8, Timestamp.from(actor.authenticatedAt()));
            statement.setString(9, actor.authenticationEvidenceRef());
            statement.setString(10, reason);
            statement.setLong(11, grantVersion);
            statement.executeUpdate();
        }
    }

    private static PlatformGrant mapGrant(ResultSet rows) throws SQLException {
        return new PlatformGrant(
                rows.getObject("grant_id", UUID.class),
                PrincipalId.of(rows.getObject("principal_id", UUID.class)),
                rows.getString("permission"),
                rows.getString("resource_type"),
                rows.getString("resource_id"),
                rows.getTimestamp("valid_from").toInstant(),
                instant(rows.getTimestamp("valid_until")),
                instant(rows.getTimestamp("revoked_at")),
                rows.getLong("version"));
    }

    private static <T> T inTransaction(SqlWork<T> work) throws SQLException {
        try (Connection connection = currentDataSource.get().getConnection()) {
            connection.setAutoCommit(false);
            try {
                T result = work.apply(connection);
                connection.commit();
                return result;
            } catch (Exception failure) {
                try {
                    connection.rollback();
                } catch (SQLException rollbackFailure) {
                    failure.addSuppressed(rollbackFailure);
                }
                if (failure instanceof SQLException sqlFailure) throw sqlFailure;
                if (failure instanceof RuntimeException runtimeFailure) throw runtimeFailure;
                throw new SQLException("platform grant transaction failed", failure);
            }
        }
    }

    /*
     * The transaction helper is invoked only through withDataSource; this holder
     * avoids threading DataSource through every small SQL callback.
     */
    private static final ThreadLocal<DataSource> currentDataSource = new ThreadLocal<>();

    private <T> T inTransaction(InstanceSqlWork<T> work) throws SQLException {
        try (Connection connection = dataSource.getConnection()) {
            connection.setAutoCommit(false);
            try {
                T result = work.apply(connection);
                connection.commit();
                return result;
            } catch (Exception failure) {
                try {
                    connection.rollback();
                } catch (SQLException rollbackFailure) {
                    failure.addSuppressed(rollbackFailure);
                }
                if (failure instanceof SQLException sqlFailure) throw sqlFailure;
                if (failure instanceof RuntimeException runtimeFailure) throw runtimeFailure;
                throw new SQLException("platform grant transaction failed", failure);
            }
        }
    }

    private <T> Uni<T> blocking(Supplier<T> supplier) {
        return Uni.createFrom().item(supplier).runSubscriptionOn(Infrastructure.getDefaultWorkerPool());
    }

    private static Timestamp timestamp(Instant value) {
        return value == null ? null : Timestamp.from(value);
    }

    private static Instant instant(Timestamp value) {
        return value == null ? null : value.toInstant();
    }

    private static String required(String value, String name) {
        Objects.requireNonNull(value, name + " is required");
        if (value.isBlank()) throw new IllegalArgumentException(name + " cannot be blank");
        return value;
    }

    @FunctionalInterface
    private interface InstanceSqlWork<T> {
        T apply(Connection connection) throws Exception;
    }

    @FunctionalInterface
    private interface SqlWork<T> {
        T apply(Connection connection) throws SQLException;
    }
}
