package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.policy.AuthorizationPolicy;
import tech.kayys.numou.security.domain.policy.PolicyStatus;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/**
 * Tenant-scoped persistence contract for immutable authorization-policy revisions.
 * Draft creation, revision creation, status transition, lifecycle evidence and
 * outbox publication intent must commit atomically in an implementation.
 */
public interface AuthorizationPolicyStorePort extends AuthorizationPolicyRepositoryPort {

    Uni<Optional<AuthorizationPolicy>> findRevision(TenantId tenantId, UUID policyId, long revision);

    /** Creates the first DRAFT revision (revision 1) for a policy identity. */
    Uni<AuthorizationPolicy> createDraft(AuthorizationPolicy draft, PrincipalId actorPrincipalId);

    /**
     * Creates revision N+1 only when N is the current highest non-DRAFT PUBLISHED
     * revision. An existing DRAFT never displaces the current published revision.
     */
    Uni<AuthorizationPolicy> createNextDraft(
            AuthorizationPolicy draft, long expectedPublishedRevision, PrincipalId actorPrincipalId);

    /**
     * Applies only DRAFT -> PUBLISHED or PUBLISHED -> REVOKED using updatedAt as
     * an optimistic concurrency token. Rule content and identity remain immutable.
     */
    Uni<AuthorizationPolicy> transition(
            AuthorizationPolicy transitioned,
            PolicyStatus expectedStatus,
            Instant expectedUpdatedAt,
            PrincipalId actorPrincipalId);
}
