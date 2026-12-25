package tech.kayys.numou.security.subjectbinding.postgres;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.PrincipalSubjectBinding;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.spi.port.PrincipalSubjectBindingRepositoryPort;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/**
 * PostgreSQL adapter. Binding row, append-only audit record and outbox event
 * are committed in the same Hibernate Reactive transaction.
 */
@ApplicationScoped
public class PostgresPrincipalSubjectBindingAdapter implements PrincipalSubjectBindingRepositoryPort {
    static final String INSERT = """
        INSERT INTO security_principal_subject_bindings
          (binding_id, tenant_id, principal_id, subject_id, subject_type,
           verification_reference, verified_at, created_at, revoked_at, version)
        VALUES (:id, :tenant, :principal, :subject, :type, :evidence, :verified, :created, NULL, 0)
        ON CONFLICT (tenant_id, principal_id, subject_type, subject_id)
          WHERE revoked_at IS NULL DO NOTHING
        RETURNING *
        """;

    @Override
    public Uni<PrincipalSubjectBinding> createIfAbsent(PrincipalSubjectBinding binding) {
        if (binding == null) return Uni.createFrom().failure(new IllegalArgumentException("binding is required"));
        return Panache.withTransaction(() -> Panache.getSession().chain(session ->
            session.createNativeQuery(INSERT, PrincipalSubjectBindingEntity.class)
                .setParameter("id", binding.id())
                .setParameter("tenant", binding.tenantId().value())
                .setParameter("principal", binding.principalId().value())
                .setParameter("subject", binding.subjectId())
                .setParameter("type", binding.subjectType())
                .setParameter("evidence", binding.verificationReference())
                .setParameter("verified", binding.verifiedAt())
                .setParameter("created", binding.createdAt())
                .getSingleResultOrNull()
                .flatMap(inserted -> {
                    if (inserted == null) {
                        return findActive(session, binding.tenantId().value(), binding.principalId().value(),
                                binding.subjectType(), binding.subjectId())
                            .onItem().ifNull().failWith(() -> new IllegalStateException(
                                "Binding conflict occurred but no active binding was found"))
                            .map(PostgresPrincipalSubjectBindingAdapter::toDomain);
                    }
                    var created = toDomain(inserted);
                    return appendEvidence(session, created, "SUBJECT_BINDING_CREATED")
                        .replaceWith(created);
                })
        ));
    }

    @Override
    public Uni<Optional<PrincipalSubjectBinding>> findById(TenantId tenantId, UUID bindingId) {
        if (tenantId == null || bindingId == null)
            return Uni.createFrom().failure(new IllegalArgumentException("tenantId and bindingId are required"));
        return Panache.withSession(() -> Panache.getSession()
            .createSelectionQuery("""
                from PrincipalSubjectBindingEntity b
                where b.tenantId = :tenant and b.id = :id
                """, PrincipalSubjectBindingEntity.class)
            .setParameter("tenant", tenantId.value()).setParameter("id", bindingId)
            .getSingleResultOrNull()
            .map(row -> Optional.ofNullable(row).map(PostgresPrincipalSubjectBindingAdapter::toDomain)));
    }

    @Override
    public Uni<Boolean> replaceIfVersion(TenantId tenantId, PrincipalSubjectBinding binding, long expectedVersion) {
        if (tenantId == null || binding == null || expectedVersion < 0
                || binding.revokedAt() == null || binding.version() != expectedVersion + 1)
            return Uni.createFrom().failure(new IllegalArgumentException("only a single-step revocation update is supported"));
        if (!tenantId.equals(binding.tenantId()))
            return Uni.createFrom().failure(new IllegalArgumentException("tenant scope does not match binding"));
        return Panache.withTransaction(() -> Panache.getSession().chain(session ->
            session.createNativeQuery("""
                UPDATE security_principal_subject_bindings
                SET revoked_at = :revoked, version = :nextVersion
                WHERE tenant_id = :tenant AND binding_id = :id
                  AND principal_id = :principal AND revoked_at IS NULL AND version = :expected
                """)
                .setParameter("revoked", binding.revokedAt())
                .setParameter("nextVersion", binding.version())
                .setParameter("tenant", tenantId.value())
                .setParameter("id", binding.id())
                .setParameter("principal", binding.principalId().value())
                .setParameter("expected", expectedVersion)
                .executeUpdate()
                .flatMap(updated -> {
                    if (updated == 0) return Uni.createFrom().item(false);
                    return appendEvidence(session, binding, "SUBJECT_BINDING_REVOKED")
                        .replaceWith(true);
                })
        ));
    }

    private static Uni<PrincipalSubjectBindingEntity> findActive(
            org.hibernate.reactive.mutiny.Mutiny.Session session, UUID tenant, UUID principal,
            String type, UUID subject) {
        return session.createSelectionQuery("""
            from PrincipalSubjectBindingEntity b
            where b.tenantId = :tenant and b.principalId = :principal
              and b.subjectType = :type and b.subjectId = :subject and b.revokedAt is null
            """, PrincipalSubjectBindingEntity.class)
            .setParameter("tenant", tenant).setParameter("principal", principal)
            .setParameter("type", type).setParameter("subject", subject)
            .getSingleResultOrNull();
    }

    private static Uni<Void> appendEvidence(org.hibernate.reactive.mutiny.Mutiny.Session session,
            PrincipalSubjectBinding binding, String eventType) {
        UUID eventId = UUID.randomUUID();
        Instant occurredAt = binding.revokedAt() == null ? binding.createdAt() : binding.revokedAt();
        String payload = "{\"bindingId\":\"" + binding.id() + "\",\"subjectType\":\"" +
                binding.subjectType() + "\",\"version\":" + binding.version() + "}";
        return session.createNativeQuery("""
            INSERT INTO security_subject_binding_audit
              (event_id, tenant_id, principal_id, binding_id, action, occurred_at, evidence_reference)
            VALUES (:event, :tenant, :principal, :binding, :action, :occurred, :evidence)
            """)
            .setParameter("event", eventId).setParameter("tenant", binding.tenantId().value())
            .setParameter("principal", binding.principalId().value()).setParameter("binding", binding.id())
            .setParameter("action", eventType).setParameter("occurred", occurredAt)
            .setParameter("evidence", binding.verificationReference()).executeUpdate()
            .flatMap(ignored -> session.createNativeQuery("""
                INSERT INTO security_subject_binding_outbox
                  (event_id, tenant_id, aggregate_id, event_type, payload, occurred_at)
                VALUES (:event, :tenant, :aggregate, :type, CAST(:payload AS jsonb), :occurred)
                """)
                .setParameter("event", eventId).setParameter("tenant", binding.tenantId().value())
                .setParameter("aggregate", binding.id()).setParameter("type", eventType)
                .setParameter("payload", payload).setParameter("occurred", occurredAt)
                .executeUpdate().replaceWithVoid());
    }

    private static PrincipalSubjectBinding toDomain(PrincipalSubjectBindingEntity row) {
        return new PrincipalSubjectBinding(row.id, TenantId.of(row.tenantId), PrincipalId.of(row.principalId),
                row.subjectId, row.subjectType, row.verificationReference, row.verifiedAt,
                row.createdAt, row.revokedAt, row.version);
    }
}
