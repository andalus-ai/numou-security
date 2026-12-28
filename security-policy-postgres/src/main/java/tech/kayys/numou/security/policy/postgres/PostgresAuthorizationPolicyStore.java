package tech.kayys.numou.security.policy.postgres;

import io.smallrye.mutiny.Uni;
import io.smallrye.mutiny.infrastructure.Infrastructure;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.Permission;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.policy.*;
import tech.kayys.numou.security.spi.port.AuthorizationPolicyStorePort;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Tenant-isolated PostgreSQL store for immutable general authorization policy revisions.
 *
 * <p>JDBC work is moved to Mutiny's worker pool. Every transaction sets the trusted
 * tenant RLS context locally, uses bound parameters, and commits lifecycle event
 * plus outbox intent atomically with the policy mutation.
 */
@ApplicationScoped
public class PostgresAuthorizationPolicyStore implements AuthorizationPolicyStorePort {

    private static final String POLICY_COLUMNS = """
            p.tenant_id AS policy_tenant_id, p.policy_id, p.revision, p.name,
            p.status, p.created_at, p.updated_at,
            r.rule_id, r.effect, r.subject_type, r.subject_identifier,
            r.permission_resource, r.permission_action, r.resource_type,
            r.resource_scope, r.resource_id, r.valid_from, r.valid_until
            """;

    private static final String FIND_EFFECTIVE = """
            WITH latest_non_draft AS (
                SELECT DISTINCT ON (policy_id)
                    tenant_id, policy_id, revision, name, status, created_at, updated_at
                FROM security_authorization_policy_revisions
                WHERE tenant_id = ? AND status <> 'DRAFT'
                ORDER BY policy_id, revision DESC
            )
            SELECT %s
            FROM latest_non_draft p
            LEFT JOIN security_authorization_policy_rules r
              ON r.tenant_id = p.tenant_id
             AND r.policy_id = p.policy_id
             AND r.revision = p.revision
            WHERE p.status = 'PUBLISHED' AND p.updated_at <= ?
            ORDER BY p.policy_id, r.rule_id
            """.formatted(POLICY_COLUMNS);

    private static final String FIND_REVISION = """
            SELECT %s
            FROM security_authorization_policy_revisions p
            LEFT JOIN security_authorization_policy_rules r
              ON r.tenant_id = p.tenant_id
             AND r.policy_id = p.policy_id
             AND r.revision = p.revision
            WHERE p.tenant_id = ? AND p.policy_id = ? AND p.revision = ?
            ORDER BY r.rule_id
            """.formatted(POLICY_COLUMNS);

    private static final String INSERT_DRAFT = """
            INSERT INTO security_authorization_policy_revisions
                (tenant_id, policy_id, revision, name, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'DRAFT', ?, ?)
            """;

    private static final String INSERT_NEXT_DRAFT = """
            INSERT INTO security_authorization_policy_revisions
                (tenant_id, policy_id, revision, name, status, created_at, updated_at)
            SELECT ?, ?, ?, ?, 'DRAFT', ?, ?
            WHERE EXISTS (
                SELECT 1
                FROM security_authorization_policy_revisions current_revision
                WHERE current_revision.tenant_id = ?
                  AND current_revision.policy_id = ?
                  AND current_revision.revision = ?
                  AND current_revision.status = 'PUBLISHED'
                  AND NOT EXISTS (
                      SELECT 1
                      FROM security_authorization_policy_revisions newer
                      WHERE newer.tenant_id = current_revision.tenant_id
                        AND newer.policy_id = current_revision.policy_id
                        AND newer.revision > current_revision.revision
                        AND newer.status <> 'DRAFT'
                  )
            )
            """;

    private static final String INSERT_RULE = """
            INSERT INTO security_authorization_policy_rules
                (tenant_id, policy_id, revision, rule_id, effect, subject_type,
                 subject_identifier, permission_resource, permission_action,
                 resource_type, resource_scope, resource_id, valid_from, valid_until)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """;

    private static final String UPDATE_STATUS = """
            UPDATE security_authorization_policy_revisions
            SET status = ?, updated_at = ?
            WHERE tenant_id = ? AND policy_id = ? AND revision = ?
              AND status = ? AND updated_at = ?
            """;

    private static final String INSERT_EVENT = """
            INSERT INTO security_authorization_policy_events
                (event_id, tenant_id, policy_id, revision, actor_principal_id,
                 event_type, occurred_at, payload)
            VALUES (?, ?, ?, ?, ?, ?, ?,
                jsonb_build_object('policyId', ?::text, 'revision', ?::bigint,
                    'name', ?::text, 'status', ?::text, 'actorPrincipalId', ?::text))
            """;

    private static final String INSERT_OUTBOX = """
            INSERT INTO security_authorization_policy_outbox
                (event_id, tenant_id, aggregate_id, event_type, payload, occurred_at)
            VALUES (?, ?, ?, ?,
                jsonb_build_object('policyId', ?::text, 'revision', ?::bigint,
                    'name', ?::text, 'status', ?::text, 'actorPrincipalId', ?::text), ?)
            """;

    private final DataSource dataSource;

    @Inject
    public PostgresAuthorizationPolicyStore(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource is required");
    }

    @Override
    public Uni<List<AuthorizationPolicy>> findEffective(TenantId tenantId, Instant evaluatedAt) {
        Objects.requireNonNull(tenantId, "tenantId is required");
        Objects.requireNonNull(evaluatedAt, "evaluatedAt is required");
        return blocking(() -> inTenantTransaction(tenantId, true, connection -> {
            try (PreparedStatement statement = connection.prepareStatement(FIND_EFFECTIVE)) {
                statement.setObject(1, tenantId.value());
                statement.setObject(2, offset(evaluatedAt));
                try (ResultSet rows = statement.executeQuery()) {
                    return mapPolicies(rows);
                }
            }
        }));
    }

    @Override
    public Uni<Optional<AuthorizationPolicy>> findRevision(
            TenantId tenantId, UUID policyId, long revision) {
        Objects.requireNonNull(tenantId, "tenantId is required");
        Objects.requireNonNull(policyId, "policyId is required");
        if (revision < 1) return Uni.createFrom().failure(
                new IllegalArgumentException("revision must be positive"));
        return blocking(() -> inTenantTransaction(tenantId, true, connection -> {
            try (PreparedStatement statement = connection.prepareStatement(FIND_REVISION)) {
                statement.setObject(1, tenantId.value());
                statement.setObject(2, policyId);
                statement.setLong(3, revision);
                try (ResultSet rows = statement.executeQuery()) {
                    List<AuthorizationPolicy> found = mapPolicies(rows);
                    if (found.size() > 1) {
                        throw new IllegalStateException("Policy revision query returned duplicate aggregates");
                    }
                    return found.stream().findFirst();
                }
            }
        }));
    }

    @Override
    public Uni<AuthorizationPolicy> createDraft(AuthorizationPolicy draft, PrincipalId actorPrincipalId) {
        validateDraft(draft, actorPrincipalId);
        if (draft.revision() != 1) {
            return Uni.createFrom().failure(new IllegalArgumentException(
                    "Initial policy draft must be revision 1"));
        }
        return blocking(() -> inTenantTransaction(draft.tenantId(), false, connection -> {
            try (PreparedStatement statement = connection.prepareStatement(INSERT_DRAFT)) {
                bindPolicyHeader(statement, draft);
                statement.executeUpdate();
            }
            insertRules(connection, draft);
            appendLifecycle(connection, draft, actorPrincipalId, "POLICY_DRAFT_CREATED");
            return draft;
        }));
    }

    @Override
    public Uni<AuthorizationPolicy> createNextDraft(
            AuthorizationPolicy draft, long expectedPublishedRevision, PrincipalId actorPrincipalId) {
        validateDraft(draft, actorPrincipalId);
        if (expectedPublishedRevision < 1 || draft.revision() != expectedPublishedRevision + 1) {
            return Uni.createFrom().failure(new IllegalArgumentException(
                    "Draft revision must be exactly one greater than expectedPublishedRevision"));
        }
        return blocking(() -> inTenantTransaction(draft.tenantId(), false, connection -> {
            try (PreparedStatement statement = connection.prepareStatement(INSERT_NEXT_DRAFT)) {
                bindPolicyHeader(statement, draft);
                statement.setObject(7, draft.tenantId().value());
                statement.setObject(8, draft.id());
                statement.setLong(9, expectedPublishedRevision);
                if (statement.executeUpdate() != 1) {
                    throw new IllegalStateException(
                            "Expected published policy revision is no longer current; draft was not created");
                }
            }
            insertRules(connection, draft);
            appendLifecycle(connection, draft, actorPrincipalId, "POLICY_REVISION_DRAFT_CREATED");
            return draft;
        }));
    }

    @Override
    public Uni<AuthorizationPolicy> transition(
            AuthorizationPolicy transitioned,
            PolicyStatus expectedStatus,
            Instant expectedUpdatedAt,
            PrincipalId actorPrincipalId) {
        Objects.requireNonNull(transitioned, "transitioned policy is required");
        Objects.requireNonNull(expectedStatus, "expectedStatus is required");
        Objects.requireNonNull(expectedUpdatedAt, "expectedUpdatedAt is required");
        Objects.requireNonNull(actorPrincipalId, "actorPrincipalId is required");

        boolean validTransition = (expectedStatus == PolicyStatus.DRAFT
                && transitioned.status() == PolicyStatus.PUBLISHED)
                || (expectedStatus == PolicyStatus.PUBLISHED
                && transitioned.status() == PolicyStatus.REVOKED);
        if (!validTransition || !transitioned.updatedAt().isAfter(expectedUpdatedAt)) {
            return Uni.createFrom().failure(new IllegalArgumentException(
                    "Only DRAFT -> PUBLISHED or PUBLISHED -> REVOKED with increasing updatedAt is supported"));
        }

        return blocking(() -> inTenantTransaction(transitioned.tenantId(), false, connection -> {
            AuthorizationPolicy current = loadRevision(connection, transitioned.tenantId(),
                    transitioned.id(), transitioned.revision())
                    .orElseThrow(() -> new IllegalStateException("Policy revision does not exist"));
            if (current.status() != expectedStatus || !current.updatedAt().equals(expectedUpdatedAt)) {
                throw new IllegalStateException("Policy revision changed concurrently");
            }
            if (!sameImmutableContent(current, transitioned)) {
                throw new IllegalArgumentException("Policy transition cannot change revision content");
            }

            try (PreparedStatement statement = connection.prepareStatement(UPDATE_STATUS)) {
                statement.setString(1, transitioned.status().name());
                statement.setObject(2, offset(transitioned.updatedAt()));
                statement.setObject(3, transitioned.tenantId().value());
                statement.setObject(4, transitioned.id());
                statement.setLong(5, transitioned.revision());
                statement.setString(6, expectedStatus.name());
                statement.setObject(7, offset(expectedUpdatedAt));
                if (statement.executeUpdate() != 1) {
                    throw new IllegalStateException("Policy lifecycle transition lost optimistic concurrency race");
                }
            }
            String eventType = transitioned.status() == PolicyStatus.PUBLISHED
                    ? "POLICY_PUBLISHED" : "POLICY_REVOKED";
            appendLifecycle(connection, transitioned, actorPrincipalId, eventType);
            return transitioned;
        }));
    }

    private Optional<AuthorizationPolicy> loadRevision(
            Connection connection, TenantId tenantId, UUID policyId, long revision) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(FIND_REVISION)) {
            statement.setObject(1, tenantId.value());
            statement.setObject(2, policyId);
            statement.setLong(3, revision);
            try (ResultSet rows = statement.executeQuery()) {
                List<AuthorizationPolicy> found = mapPolicies(rows);
                if (found.size() > 1) throw new IllegalStateException("Duplicate policy revision aggregates");
                return found.stream().findFirst();
            }
        }
    }

    private static List<AuthorizationPolicy> mapPolicies(ResultSet rows) throws SQLException {
        Map<UUID, PolicyAccumulator> policies = new LinkedHashMap<>();
        while (rows.next()) {
            UUID policyId = rows.getObject("policy_id", UUID.class);
            PolicyAccumulator aggregate = policies.computeIfAbsent(policyId, ignored ->
                    new PolicyAccumulator(
                            TenantId.of(rowsUuid(rows, "policy_tenant_id")),
                            policyId,
                            rowsLong(rows, "revision"),
                            rowsString(rows, "name"),
                            PolicyStatus.valueOf(rowsString(rows, "status")),
                            rowsInstant(rows, "created_at"),
                            rowsInstant(rows, "updated_at")));
            UUID ruleId = rows.getObject("rule_id", UUID.class);
            if (ruleId != null) {
                String resourceType = rows.getString("resource_type");
                PolicyResource resource = new PolicyResource(
                        resourceType,
                        PolicyResourceScope.valueOf(rows.getString("resource_scope")),
                        rows.getString("resource_id"));
                aggregate.rules.add(new PolicyRule(
                        ruleId,
                        PolicyEffect.valueOf(rows.getString("effect")),
                        new PolicySubject(PolicySubjectType.valueOf(rows.getString("subject_type")),
                                rows.getString("subject_identifier")),
                        Permission.of(rows.getString("permission_resource"), rows.getString("permission_action")),
                        resource,
                        rowsInstant(rows, "valid_from"),
                        rowsInstantNullable(rows, "valid_until")));
            }
        }
        return policies.values().stream().map(PolicyAccumulator::toDomain).toList();
    }

    private static UUID rowsUuid(ResultSet rows, String column) {
        try { return rows.getObject(column, UUID.class); }
        catch (SQLException e) { throw new RowMappingException(e); }
    }

    private static long rowsLong(ResultSet rows, String column) {
        try { return rows.getLong(column); }
        catch (SQLException e) { throw new RowMappingException(e); }
    }

    private static String rowsString(ResultSet rows, String column) {
        try { return rows.getString(column); }
        catch (SQLException e) { throw new RowMappingException(e); }
    }

    private static Instant rowsInstant(ResultSet rows, String column) {
        try { return rows.getObject(column, OffsetDateTime.class).toInstant(); }
        catch (SQLException e) { throw new RowMappingException(e); }
    }

    private static Instant rowsInstantNullable(ResultSet rows, String column) {
        try {
            OffsetDateTime value = rows.getObject(column, OffsetDateTime.class);
            return value == null ? null : value.toInstant();
        } catch (SQLException e) { throw new RowMappingException(e); }
    }

    private static void bindPolicyHeader(PreparedStatement statement, AuthorizationPolicy policy)
            throws SQLException {
        statement.setObject(1, policy.tenantId().value());
        statement.setObject(2, policy.id());
        statement.setLong(3, policy.revision());
        statement.setString(4, policy.name());
        statement.setObject(5, offset(policy.createdAt()));
        statement.setObject(6, offset(policy.updatedAt()));
    }

    private static void insertRules(Connection connection, AuthorizationPolicy policy) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(INSERT_RULE)) {
            for (PolicyRule rule : policy.rules()) {
                statement.setObject(1, policy.tenantId().value());
                statement.setObject(2, policy.id());
                statement.setLong(3, policy.revision());
                statement.setObject(4, rule.id());
                statement.setString(5, rule.effect().name());
                statement.setString(6, rule.subject().type().name());
                statement.setString(7, rule.subject().identifier());
                statement.setString(8, rule.permission().resource());
                statement.setString(9, rule.permission().action());
                statement.setString(10, rule.resource().resourceType());
                statement.setString(11, rule.resource().scope().name());
                statement.setString(12, rule.resource().resourceId());
                statement.setObject(13, offset(rule.validFrom()));
                statement.setObject(14, rule.validUntil() == null ? null : offset(rule.validUntil()));
                statement.addBatch();
            }
            statement.executeBatch();
        }
    }

    private static void appendLifecycle(
            Connection connection, AuthorizationPolicy policy, PrincipalId actor, String eventType)
            throws SQLException {
        UUID eventId = UUID.randomUUID();
        Instant occurredAt = policy.updatedAt();
        try (PreparedStatement event = connection.prepareStatement(INSERT_EVENT)) {
            event.setObject(1, eventId);
            event.setObject(2, policy.tenantId().value());
            event.setObject(3, policy.id());
            event.setLong(4, policy.revision());
            event.setObject(5, actor.value());
            event.setString(6, eventType);
            event.setObject(7, offset(occurredAt));
            event.setObject(8, policy.id());
            event.setLong(9, policy.revision());
            event.setString(10, policy.name());
            event.setString(11, policy.status().name());
            event.setString(12, actor.value().toString());
            event.executeUpdate();
        }
        try (PreparedStatement outbox = connection.prepareStatement(INSERT_OUTBOX)) {
            outbox.setObject(1, eventId);
            outbox.setObject(2, policy.tenantId().value());
            outbox.setObject(3, policy.id());
            outbox.setString(4, eventType);
            outbox.setString(5, policy.id().toString());
            outbox.setLong(6, policy.revision());
            outbox.setString(7, policy.name());
            outbox.setString(8, policy.status().name());
            outbox.setString(9, actor.value().toString());
            outbox.setObject(10, offset(occurredAt));
            outbox.executeUpdate();
        }
    }

    private static boolean sameImmutableContent(AuthorizationPolicy left, AuthorizationPolicy right) {
        return left.id().equals(right.id())
                && left.tenantId().equals(right.tenantId())
                && left.name().equals(right.name())
                && left.revision() == right.revision()
                && left.rules().equals(right.rules())
                && left.createdAt().equals(right.createdAt());
    }

    private static void validateDraft(AuthorizationPolicy draft, PrincipalId actor) {
        Objects.requireNonNull(draft, "draft is required");
        Objects.requireNonNull(actor, "actorPrincipalId is required");
        if (draft.status() != PolicyStatus.DRAFT) {
            throw new IllegalArgumentException("Only DRAFT policies can be inserted");
        }
    }

    private <T> Uni<T> blocking(Supplier<T> operation) {
        return Uni.createFrom().item(operation::get)
                .runSubscriptionOn(Infrastructure.getDefaultWorkerPool());
    }

    private <T> T inTenantTransaction(
            TenantId tenantId, boolean readOnly, SqlWork<T> work) {
        try (Connection connection = dataSource.getConnection()) {
            boolean previousAutoCommit = connection.getAutoCommit();
            boolean previousReadOnly = connection.isReadOnly();
            int previousIsolation = connection.getTransactionIsolation();
            connection.setReadOnly(readOnly);
            connection.setTransactionIsolation(readOnly
                    ? Connection.TRANSACTION_REPEATABLE_READ
                    : Connection.TRANSACTION_READ_COMMITTED);
            connection.setAutoCommit(false);
            try {
                setTenantContext(connection, tenantId);
                T result = work.apply(connection);
                connection.commit();
                return result;
            } catch (SQLException | RuntimeException failure) {
                rollback(connection, failure);
                if (failure instanceof SQLException sql) {
                    throw new AuthorizationPolicyPersistenceException(
                            "Authorization policy PostgreSQL operation failed", sql);
                }
                throw failure;
            } finally {
                connection.setAutoCommit(previousAutoCommit);
                connection.setTransactionIsolation(previousIsolation);
                connection.setReadOnly(previousReadOnly);
            }
        } catch (SQLException failure) {
            throw new AuthorizationPolicyPersistenceException(
                    "Unable to open authorization policy PostgreSQL transaction", failure);
        }
    }

    private static void setTenantContext(Connection connection, TenantId tenantId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT set_config('app.tenant_id', ?, true)")) {
            statement.setString(1, tenantId.value().toString());
            statement.execute();
        }
    }

    private static void rollback(Connection connection, Throwable failure) {
        try {
            connection.rollback();
        } catch (SQLException rollbackFailure) {
            failure.addSuppressed(rollbackFailure);
        }
    }

    private static OffsetDateTime offset(Instant instant) {
        return OffsetDateTime.ofInstant(instant, ZoneOffset.UTC);
    }

    @FunctionalInterface
    private interface SqlWork<T> {
        T apply(Connection connection) throws SQLException;
    }

    private static final class PolicyAccumulator {
        private final TenantId tenantId;
        private final UUID id;
        private final long revision;
        private final String name;
        private final PolicyStatus status;
        private final Instant createdAt;
        private final Instant updatedAt;
        private final List<PolicyRule> rules = new ArrayList<>();

        private PolicyAccumulator(TenantId tenantId, UUID id, long revision, String name,
                                  PolicyStatus status, Instant createdAt, Instant updatedAt) {
            this.tenantId = tenantId;
            this.id = id;
            this.revision = revision;
            this.name = name;
            this.status = status;
            this.createdAt = createdAt;
            this.updatedAt = updatedAt;
        }

        private AuthorizationPolicy toDomain() {
            return new AuthorizationPolicy(id, tenantId, name, revision, status,
                    rules, createdAt, updatedAt);
        }
    }

    private static final class RowMappingException extends RuntimeException {
        private RowMappingException(SQLException cause) { super(cause); }
    }
}
