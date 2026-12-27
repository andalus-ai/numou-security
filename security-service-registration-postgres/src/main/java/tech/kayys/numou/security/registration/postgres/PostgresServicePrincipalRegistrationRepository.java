package tech.kayys.numou.security.registration.postgres;

import io.smallrye.mutiny.Uni;
import io.smallrye.mutiny.infrastructure.Infrastructure;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.ServiceCapabilityGrant;
import tech.kayys.numou.security.domain.authorization.ServicePrincipalRegistration;
import tech.kayys.numou.security.domain.authorization.ServiceRegistrationStatus;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.valueobject.ActionType;
import tech.kayys.numou.security.spi.port.ServicePrincipalRegistrationRepositoryPort;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.HashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * JDBC adapter with explicit tenant predicates, transactional child-row replacement,
 * optimistic concurrency and a metadata-only transactional outbox.
 */
@ApplicationScoped
public class PostgresServicePrincipalRegistrationRepository implements ServicePrincipalRegistrationRepositoryPort {
    private final DataSource dataSource;

    @Inject
    public PostgresServicePrincipalRegistrationRepository(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource is required");
    }

    @Override
    public Uni<Boolean> createIfAbsent(ServicePrincipalRegistration registration) {
        Objects.requireNonNull(registration, "registration is required");
        if (registration.version() != 0 || registration.status() != ServiceRegistrationStatus.ACTIVE
                || registration.revokedAt() != null) {
            return Uni.createFrom().failure(new IllegalArgumentException(
                    "new registrations must be ACTIVE, unrevoked and start at version zero"));
        }
        return blocking(() -> inTransaction(registration.tenantId().value(), connection -> {
            String sql = """
                    INSERT INTO security_service_registration
                    (registration_id, tenant_id, principal_id, service_name, issuer, status,
                     effective_at, expires_at, created_at, updated_at, revoked_at, version)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    ON CONFLICT (tenant_id, principal_id) DO NOTHING
                    RETURNING registration_id
                    """;
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                bindRegistration(statement, registration);
                try (ResultSet rows = statement.executeQuery()) {
                    if (!rows.next()) return false;
                }
            }
            replaceChildren(connection, registration);
            appendOutbox(connection, registration, "REGISTERED");
            return true;
        }));
    }

    @Override
    public Uni<Optional<ServicePrincipalRegistration>> findByPrincipal(TenantId tenantId, PrincipalId principalId) {
        Objects.requireNonNull(tenantId, "tenantId is required");
        Objects.requireNonNull(principalId, "principalId is required");
        return blocking(() -> inTransaction(tenantId.value(), connection ->
                find(connection, tenantId.value(), "principal_id", principalId.value())));
    }

    @Override
    public Uni<Optional<ServicePrincipalRegistration>> findById(TenantId tenantId, UUID registrationId) {
        Objects.requireNonNull(tenantId, "tenantId is required");
        Objects.requireNonNull(registrationId, "registrationId is required");
        return blocking(() -> inTransaction(tenantId.value(), connection ->
                find(connection, tenantId.value(), "registration_id", registrationId)));
    }

    @Override
    public Uni<Boolean> replaceIfVersion(TenantId tenantId, ServicePrincipalRegistration registration,
                                         long expectedVersion) {
        Objects.requireNonNull(tenantId, "tenantId is required");
        Objects.requireNonNull(registration, "registration is required");
        if (!tenantId.equals(registration.tenantId())) {
            return Uni.createFrom().failure(new IllegalArgumentException("tenant does not match registration"));
        }
        if (expectedVersion < 0 || registration.version() != expectedVersion + 1) {
            return Uni.createFrom().failure(new IllegalArgumentException("replacement version must be expectedVersion + 1"));
        }
        return blocking(() -> inTransaction(tenantId.value(), connection -> {
            Optional<ServicePrincipalRegistration> stored = find(
                    connection, tenantId.value(), "registration_id", registration.id());
            if (stored.isEmpty() || !sameImmutableBinding(stored.get(), registration)) return false;

            String sql = """
                    UPDATE security_service_registration
                    SET status=?, updated_at=?, revoked_at=?, version=?
                    WHERE tenant_id=? AND registration_id=? AND version=? AND status <> 'REVOKED' AND updated_at <= ?
                    """;
            int updated;
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setString(1, registration.status().name());
                statement.setTimestamp(2, Timestamp.from(registration.updatedAt()));
                statement.setTimestamp(3, timestamp(registration.revokedAt()));
                statement.setLong(4, registration.version());
                statement.setObject(5, tenantId.value());
                statement.setObject(6, registration.id());
                statement.setLong(7, expectedVersion);
                statement.setTimestamp(8, Timestamp.from(registration.updatedAt()));
                updated = statement.executeUpdate();
            }
            if (updated == 0) return false;
            replaceCapabilities(connection, registration);
            appendOutbox(connection, registration, eventType(stored.get(), registration));
            return true;
        }));
    }

    private Optional<ServicePrincipalRegistration> find(Connection connection, UUID tenant, String key, UUID value)
            throws SQLException {
        if (!key.equals("principal_id") && !key.equals("registration_id")) {
            throw new IllegalArgumentException("unsupported lookup key");
        }
        String sql = "SELECT * FROM security_service_registration WHERE tenant_id=? AND " + key + "=?";
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setObject(1, tenant);
            statement.setObject(2, value);
            try (ResultSet rows = statement.executeQuery()) {
                if (!rows.next()) return Optional.empty();
                UUID registrationId = rows.getObject("registration_id", UUID.class);
                Set<String> audiences = new HashSet<>();
                try (PreparedStatement child = connection.prepareStatement(
                        "SELECT audience FROM security_service_registration_audience WHERE tenant_id=? AND registration_id=?")) {
                    child.setObject(1, tenant); child.setObject(2, registrationId);
                    try (ResultSet values = child.executeQuery()) { while (values.next()) audiences.add(values.getString(1)); }
                }
                Set<ServiceCapabilityGrant> capabilities = new HashSet<>();
                try (PreparedStatement child = connection.prepareStatement(
                        "SELECT required_scope, action, resource_type FROM security_service_registration_capability WHERE tenant_id=? AND registration_id=?")) {
                    child.setObject(1, tenant); child.setObject(2, registrationId);
                    try (ResultSet values = child.executeQuery()) {
                        while (values.next()) capabilities.add(new ServiceCapabilityGrant(
                                values.getString(1), ActionType.valueOf(values.getString(2)), values.getString(3)));
                    }
                }
                return Optional.of(new ServicePrincipalRegistration(
                        registrationId,
                        TenantId.of(tenant),
                        PrincipalId.of(rows.getObject("principal_id", UUID.class)),
                        rows.getString("service_name"), rows.getString("issuer"),
                        audiences, capabilities,
                        ServiceRegistrationStatus.valueOf(rows.getString("status")),
                        rows.getTimestamp("effective_at").toInstant(),
                        instant(rows.getTimestamp("expires_at")),
                        rows.getTimestamp("created_at").toInstant(),
                        rows.getTimestamp("updated_at").toInstant(),
                        instant(rows.getTimestamp("revoked_at")),
                        rows.getLong("version")));
            }
        }
    }

    private static void bindRegistration(PreparedStatement statement, ServicePrincipalRegistration value)
            throws SQLException {
        statement.setObject(1, value.id());
        statement.setObject(2, value.tenantId().value());
        statement.setObject(3, value.principalId().value());
        statement.setString(4, value.serviceName());
        statement.setString(5, value.issuer());
        statement.setString(6, value.status().name());
        statement.setTimestamp(7, Timestamp.from(value.effectiveAt()));
        statement.setTimestamp(8, timestamp(value.expiresAt()));
        statement.setTimestamp(9, Timestamp.from(value.createdAt()));
        statement.setTimestamp(10, Timestamp.from(value.updatedAt()));
        statement.setTimestamp(11, timestamp(value.revokedAt()));
    }

    private static void replaceChildren(Connection connection, ServicePrincipalRegistration value)
            throws SQLException {
        try (PreparedStatement insert = connection.prepareStatement(
                "INSERT INTO security_service_registration_audience (tenant_id, registration_id, audience) VALUES (?, ?, ?)")) {
            for (String audience : value.audiences()) {
                insert.setObject(1, value.tenantId().value()); insert.setObject(2, value.id());
                insert.setString(3, audience); insert.addBatch();
            }
            insert.executeBatch();
        }
        replaceCapabilities(connection, value);
    }

    private static void replaceCapabilities(Connection connection, ServicePrincipalRegistration value)
            throws SQLException {
        try (PreparedStatement delete = connection.prepareStatement(
                "DELETE FROM security_service_registration_capability WHERE tenant_id=? AND registration_id=?")) {
            delete.setObject(1, value.tenantId().value()); delete.setObject(2, value.id()); delete.executeUpdate();
        }
        try (PreparedStatement insert = connection.prepareStatement("""
                INSERT INTO security_service_registration_capability
                (tenant_id, registration_id, required_scope, action, resource_type) VALUES (?, ?, ?, ?, ?)
                """)) {
            for (ServiceCapabilityGrant grant : value.capabilities()) {
                insert.setObject(1, value.tenantId().value()); insert.setObject(2, value.id());
                insert.setString(3, grant.requiredScope()); insert.setString(4, grant.action().name());
                insert.setString(5, grant.resourceType()); insert.addBatch();
            }
            insert.executeBatch();
        }
    }

    private static void appendOutbox(Connection connection, ServicePrincipalRegistration value, String eventType)
            throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("""
                INSERT INTO security_service_registration_outbox
                (event_id, tenant_id, registration_id, principal_id, aggregate_version, event_type, occurred_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """)) {
            statement.setObject(1, UUID.randomUUID());
            statement.setObject(2, value.tenantId().value());
            statement.setObject(3, value.id());
            statement.setObject(4, value.principalId().value());
            statement.setLong(5, value.version());
            statement.setString(6, eventType);
            statement.setTimestamp(7, Timestamp.from(value.updatedAt()));
            statement.executeUpdate();
        }
    }

    private static boolean sameImmutableBinding(ServicePrincipalRegistration current,
                                                ServicePrincipalRegistration replacement) {
        return current.tenantId().equals(replacement.tenantId())
                && current.principalId().equals(replacement.principalId())
                && current.serviceName().equals(replacement.serviceName())
                && current.issuer().equals(replacement.issuer())
                && current.audiences().equals(replacement.audiences())
                && current.effectiveAt().equals(replacement.effectiveAt())
                && Objects.equals(current.expiresAt(), replacement.expiresAt())
                && current.createdAt().equals(replacement.createdAt());
    }

    private static String eventType(ServicePrincipalRegistration current,
                                    ServicePrincipalRegistration replacement) {
        if (current.status() == replacement.status()) return "UPDATED";
        return switch (replacement.status()) {
            case ACTIVE -> "ACTIVATED";
            case SUSPENDED -> "SUSPENDED";
            case REVOKED -> "REVOKED";
        };
    }

    private static Timestamp timestamp(Instant value) { return value == null ? null : Timestamp.from(value); }
    private static Instant instant(Timestamp value) { return value == null ? null : value.toInstant(); }

    private <T> Uni<T> blocking(Supplier<T> work) {
        return Uni.createFrom().item(work).runSubscriptionOn(Infrastructure.getDefaultWorkerPool());
    }

    private <T> T inTransaction(UUID tenantId, SqlWork<T> work) {
        try (Connection connection = dataSource.getConnection()) {
            boolean autoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try {
                try (PreparedStatement setting = connection.prepareStatement("SELECT set_config('app.tenant_id', ?, true)")) {
                    setting.setString(1, tenantId.toString()); setting.execute();
                }
                T result = work.run(connection);
                connection.commit();
                return result;
            } catch (Exception failure) {
                try { connection.rollback(); } catch (SQLException rollback) { failure.addSuppressed(rollback); }
                if (failure instanceof RuntimeException runtime) throw runtime;
                throw new SQLException("Transactional service registration operation failed", failure);
            } finally {
                connection.setAutoCommit(autoCommit);
            }
        } catch (Exception failure) {
            throw new ServiceRegistrationPersistenceException("Service registration persistence failed", failure);
        }
    }

    @FunctionalInterface private interface SqlWork<T> {
        T run(Connection connection) throws Exception;
    }
}
