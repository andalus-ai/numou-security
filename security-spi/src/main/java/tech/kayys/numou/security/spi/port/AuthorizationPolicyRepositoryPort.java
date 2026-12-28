package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.policy.AuthorizationPolicy;

import java.time.Instant;
import java.util.List;

/**
 * Reads the effective tenant-owned policy snapshot for one evaluation instant.
 *
 * <p>Implementations must enforce tenant predicates in the query itself and provide a
 * consistent snapshot. For each policy ID, select the highest non-DRAFT revision
 * (PUBLISHED or REVOKED); return it only when PUBLISHED and effective at the requested
 * instant. A newer REVOKED revision suppresses older published revisions. DRAFT
 * revisions do not replace the currently effective published revision.
 *
 * <p>Returning multiple non-draft revisions for one policy ID is a contract violation;
 * the evaluator independently rejects that ambiguous result. Never return policies
 * belonging to another tenant.
 */
@FunctionalInterface
public interface AuthorizationPolicyRepositoryPort {

    Uni<List<AuthorizationPolicy>> findEffective(TenantId tenantId, Instant evaluatedAt);
}
