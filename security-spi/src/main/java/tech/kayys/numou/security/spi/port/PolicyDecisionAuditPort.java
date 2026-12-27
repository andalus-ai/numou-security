package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.policy.PolicyDecisionAuditRecord;

/**
 * Durable append-only evidence sink for general policy decisions.
 *
 * <p>The application service waits for this append before returning a decision.
 * Audit failure is propagated and must never be converted into ALLOW or silently
 * discarded. Implementations should persist this record transactionally with any
 * enclosing operation where the platform transaction boundary permits it.
 */
@FunctionalInterface
public interface PolicyDecisionAuditPort {

    Uni<Void> append(PolicyDecisionAuditRecord record);
}
