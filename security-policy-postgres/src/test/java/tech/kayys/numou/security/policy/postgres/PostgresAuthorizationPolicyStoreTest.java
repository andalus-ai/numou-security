package tech.kayys.numou.security.policy.postgres;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.postgresql.ds.PGSimpleDataSource;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.Permission;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.policy.*;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@Testcontainers(disabledWithoutDocker = true)
class PostgresAuthorizationPolicyStoreTest {

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");

    private static DataSource dataSource;
    private static final TenantId TENANT = TenantId.of(UUID.fromString(
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));
    private static final PrincipalId ACTOR = PrincipalId.of(UUID.fromString(
            "cccccccc-cccc-cccc-cccc-cccccccccccc"));
    private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");

    @BeforeAll
    static void migrate() {
        PGSimpleDataSource source = new PGSimpleDataSource();
        source.setURL(POSTGRES.getJdbcUrl());
        source.setUser(POSTGRES.getUsername());
        source.setPassword(POSTGRES.getPassword());
        dataSource = source;
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();
    }

    private PostgresAuthorizationPolicyStore store() {
        return new PostgresAuthorizationPolicyStore(dataSource);
    }

    @Test
    void persistsDraftAndOnlyReturnsItAfterPublication() {
        UUID policyId = UUID.randomUUID();
        AuthorizationPolicy draft = draft(policyId, TENANT, NOW, "invoice");
        PostgresAuthorizationPolicyStore store = store();

        assertEquals(draft, store.createDraft(draft, ACTOR).await().indefinitely());
        assertEquals(Optional.of(draft), store.findRevision(TENANT, policyId, 1).await().indefinitely());
        assertTrue(store.findEffective(TENANT, NOW.plusSeconds(1)).await().indefinitely().isEmpty());

        AuthorizationPolicy published = draft.publish(NOW.plusSeconds(10));
        store.transition(published, PolicyStatus.DRAFT, draft.updatedAt(), ACTOR)
                .await().indefinitely();

        assertEquals(List.of(published),
                store.findEffective(TENANT, NOW.plusSeconds(11)).await().indefinitely());
        assertEquals(1, count("security_authorization_policy_events", policyId));
        assertEquals(1, count("security_authorization_policy_outbox", policyId));
    }

    @Test
    void draftRevisionDoesNotDisplacePublishedRevisionAndPublishedRevisionDoes() {
        UUID policyId = UUID.randomUUID();
        PostgresAuthorizationPolicyStore store = store();
        AuthorizationPolicy draft1 = draft(policyId, TENANT, NOW, "invoice");
        store.createDraft(draft1, ACTOR).await().indefinitely();
        AuthorizationPolicy published1 = draft1.publish(NOW.plusSeconds(5));
        store.transition(published1, PolicyStatus.DRAFT, draft1.updatedAt(), ACTOR)
                .await().indefinitely();

        AuthorizationPolicy draft2 = published1.revise("invoice-v2",
                List.of(rule(NOW.plusSeconds(10), "invoice", "invoice-v2")), NOW.plusSeconds(10));
        store.createNextDraft(draft2, 1, ACTOR).await().indefinitely();

        assertEquals(List.of(published1),
                store.findEffective(TENANT, NOW.plusSeconds(20)).await().indefinitely());

        AuthorizationPolicy published2 = draft2.publish(NOW.plusSeconds(30));
        store.transition(published2, PolicyStatus.DRAFT, draft2.updatedAt(), ACTOR)
                .await().indefinitely();

        assertEquals(List.of(published2),
                store.findEffective(TENANT, NOW.plusSeconds(31)).await().indefinitely());
        assertTrue(store.findEffective(TENANT, NOW.plusSeconds(29)).await().indefinitely().isEmpty(),
                "a future latest non-DRAFT revision must not reactivate an older revision");
    }

    @Test
    void revokedLatestRevisionSuppressesOlderPublishedRevision() {
        UUID policyId = UUID.randomUUID();
        PostgresAuthorizationPolicyStore store = store();
        AuthorizationPolicy draft1 = draft(policyId, TENANT, NOW, "invoice");
        store.createDraft(draft1, ACTOR).await().indefinitely();
        AuthorizationPolicy published = draft1.publish(NOW.plusSeconds(5));
        store.transition(published, PolicyStatus.DRAFT, draft1.updatedAt(), ACTOR)
                .await().indefinitely();

        AuthorizationPolicy revoked = published.revoke(NOW.plusSeconds(20));
        store.transition(revoked, PolicyStatus.PUBLISHED, published.updatedAt(), ACTOR)
                .await().indefinitely();

        assertTrue(store.findEffective(TENANT, NOW.plusSeconds(21)).await().indefinitely().isEmpty());
        assertEquals(Optional.of(revoked),
                store.findRevision(TENANT, policyId, 1).await().indefinitely());
    }

    @Test
    void tenantPredicatesPreventCrossTenantRevisionReads() {
        UUID policyId = UUID.randomUUID();
        AuthorizationPolicy draft = draft(policyId, TENANT, NOW, "invoice");
        store().createDraft(draft, ACTOR).await().indefinitely();

        TenantId otherTenant = TenantId.of(UUID.randomUUID());
        assertEquals(Optional.empty(),
                store().findRevision(otherTenant, policyId, 1).await().indefinitely());
        assertTrue(store().findEffective(otherTenant, NOW.plusSeconds(1)).await().indefinitely().isEmpty());
    }

    @Test
    void optimisticTransitionRejectsStaleStatusAndTimestamp() {
        UUID policyId = UUID.randomUUID();
        PostgresAuthorizationPolicyStore store = store();
        AuthorizationPolicy draft = draft(policyId, TENANT, NOW, "invoice");
        store.createDraft(draft, ACTOR).await().indefinitely();
        AuthorizationPolicy published = draft.publish(NOW.plusSeconds(5));
        store.transition(published, PolicyStatus.DRAFT, draft.updatedAt(), ACTOR)
                .await().indefinitely();

        assertThrows(IllegalStateException.class, () -> store.transition(
                published, PolicyStatus.DRAFT, draft.updatedAt(), ACTOR).await().indefinitely());
    }

    @Test
    void nextDraftRequiresCurrentPublishedRevision() {
        UUID policyId = UUID.randomUUID();
        PostgresAuthorizationPolicyStore store = store();
        AuthorizationPolicy draft1 = draft(policyId, TENANT, NOW, "invoice");
        store.createDraft(draft1, ACTOR).await().indefinitely();
        AuthorizationPolicy published1 = draft1.publish(NOW.plusSeconds(5));
        store.transition(published1, PolicyStatus.DRAFT, draft1.updatedAt(), ACTOR)
                .await().indefinitely();

        AuthorizationPolicy draft2 = published1.revise("invoice-v2",
                List.of(rule(NOW.plusSeconds(10), "invoice", "invoice-v2")), NOW.plusSeconds(10));
        store.createNextDraft(draft2, 1, ACTOR).await().indefinitely();
        AuthorizationPolicy invalidDraft3 = new AuthorizationPolicy(
                policyId, TENANT, "invoice-v3", 3, PolicyStatus.DRAFT,
                List.of(rule(NOW.plusSeconds(11), "invoice", "invoice-v3")),
                NOW.plusSeconds(11), NOW.plusSeconds(11));

        assertThrows(IllegalStateException.class, () ->
                store.createNextDraft(invalidDraft3, 2, ACTOR).await().indefinitely());
    }

    @Test
    void lifecycleEventFailureRollsBackRevisionAndRules() throws Exception {
        UUID policyId = UUID.randomUUID();
        try (Connection connection = dataSource.getConnection(); Statement statement = connection.createStatement()) {
            statement.execute("""
                    CREATE OR REPLACE FUNCTION reject_authorization_policy_event() RETURNS trigger AS $$
                    BEGIN RAISE EXCEPTION 'forced lifecycle event failure'; END;
                    $$ LANGUAGE plpgsql
                    """);
            statement.execute("""
                    CREATE TRIGGER reject_authorization_policy_event_trigger
                    BEFORE INSERT ON security_authorization_policy_events
                    FOR EACH ROW EXECUTE FUNCTION reject_authorization_policy_event()
                    """);
        }

        try {
            AuthorizationPolicy draft = draft(policyId, TENANT, NOW, "invoice");
            assertThrows(RuntimeException.class,
                    () -> store().createDraft(draft, ACTOR).await().indefinitely());
            assertEquals(Optional.empty(),
                    store().findRevision(TENANT, policyId, 1).await().indefinitely());
        } finally {
            try (Connection connection = dataSource.getConnection(); Statement statement = connection.createStatement()) {
                statement.execute("DROP TRIGGER IF EXISTS reject_authorization_policy_event_trigger ON security_authorization_policy_events");
                statement.execute("DROP FUNCTION IF EXISTS reject_authorization_policy_event()");
            }
        }
    }

    @Test
    void databaseRejectsMutationOfPublishedRuleContent() throws Exception {
        UUID policyId = UUID.randomUUID();
        AuthorizationPolicy draft = draft(policyId, TENANT, NOW, "invoice");
        PostgresAuthorizationPolicyStore store = store();
        store.createDraft(draft, ACTOR).await().indefinitely();
        AuthorizationPolicy published = draft.publish(NOW.plusSeconds(5));
        store.transition(published, PolicyStatus.DRAFT, draft.updatedAt(), ACTOR).await().indefinitely();

        assertThrows(Exception.class, () -> {
            try (Connection connection = dataSource.getConnection();
                 PreparedStatement statement = connection.prepareStatement("""
                     UPDATE security_authorization_policy_rules
                     SET subject_identifier = 'tampered'
                     WHERE tenant_id = ? AND policy_id = ? AND revision = 1
                     """)) {
                statement.setObject(1, TENANT.value());
                statement.setObject(2, policyId);
                statement.executeUpdate();
            }
        });
    }

    private static AuthorizationPolicy draft(UUID id, TenantId tenant, Instant createdAt, String resourceType) {
        return AuthorizationPolicy.draft(id, tenant, "policy-" + id,
                List.of(rule(createdAt, resourceType, "subject-" + id)), createdAt);
    }

    private static PolicyRule rule(Instant validFrom, String resourceType, String subjectId) {
        return new PolicyRule(UUID.randomUUID(), PolicyEffect.ALLOW,
                PolicySubject.principal(subjectId),
                Permission.of(resourceType, "read"),
                PolicyResource.resourceType(resourceType), validFrom, null);
    }

    private static long count(String table, UUID policyId) throws Exception {
        if (!table.equals("security_authorization_policy_events")
                && !table.equals("security_authorization_policy_outbox")) {
            throw new IllegalArgumentException("unexpected table");
        }
        String keyColumn = table.equals("security_authorization_policy_events") ? "policy_id" : "aggregate_id";
        try (Connection connection = dataSource.getConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT count(*) FROM " + table + " WHERE " + keyColumn + " = ?")) {
            statement.setObject(1, policyId);
            try (var rows = statement.executeQuery()) {
                assertTrue(rows.next());
                return rows.getLong(1);
            }
        }
    }
}
