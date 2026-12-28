package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.spi.query.AuthorizedResourcePage;
import tech.kayys.numou.security.spi.query.AuthorizedResourcePageRequest;
import tech.kayys.numou.security.spi.query.AuthorizedResourceQuery;

/**
 * Resource-owner persistence boundary for an already-authorized collection query.
 *
 * <p>Every implementation is capability-owned. It MUST resolve the owner scope
 * from trusted server-side state and enforce its predicate together with the
 * policy scope predicate, verified tenant predicate, and keyset/page bounds in
 * the same database query. It must not fetch a broad result and filter it in
 * memory, accept client-provided tenant/principal/scope IDs, or interpolate
 * scope identifiers into SQL.
 *
 * <p>Policy predicate semantics:
 * tenant_id = verified tenant AND
 * (type-wide ALLOW OR resource ID in explicit allowed IDs) AND
 * resource ID not in explicit denied IDs.
 *
 * <p>The owner predicate (ownership, assignment, visibility, lifecycle) is
 * additional and mandatory. The repository must revalidate both scope
 * bindings and expiry at execution time, not rely solely on earlier service
 * validation. Continuation tokens must be opaque, bounded, and bound to both
 * scope IDs, tenant, principal, resource type, action, filters, and sort order.
 *
 * <p>SQL/table/column details remain in the owning capability. Security never
 * supplies SQL fragments or persistence-specific identifiers.
 */
@FunctionalInterface
public interface AuthorizedResourceQueryRepositoryPort<T> {

    Uni<AuthorizedResourcePage<T>> execute(
            AuthorizedResourceQuery authorization,
            AuthorizedResourcePageRequest pageRequest);
}
