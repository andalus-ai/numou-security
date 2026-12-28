package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authorization.PrincipalKind;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.port.AuthorizedResourceQueryRepositoryPort;
import tech.kayys.numou.security.spi.port.CurrentPrincipalContextPort;
import tech.kayys.numou.security.spi.query.AuthorizedResourcePage;
import tech.kayys.numou.security.spi.query.AuthorizedResourcePageRequest;
import tech.kayys.numou.security.spi.query.AuthorizedResourceQuery;

import java.time.Clock;
import java.util.Objects;

/**
 * Final application boundary between issued collection scopes and owner-owned
 * persistence. The repository must repeat binding/expiry validation atomically
 * with query execution because a scope may expire after this preflight check.
 */
public final class AuthorizedResourceQueryExecutionService<T> {

    private final CurrentPrincipalContextPort currentPrincipalContext;
    private final AuthorizedResourceQueryRepositoryPort<T> repository;
    private final Clock clock;

    public AuthorizedResourceQueryExecutionService(
            CurrentPrincipalContextPort currentPrincipalContext,
            AuthorizedResourceQueryRepositoryPort<T> repository,
            Clock clock) {
        this.currentPrincipalContext = Objects.requireNonNull(currentPrincipalContext);
        this.repository = Objects.requireNonNull(repository);
        this.clock = Objects.requireNonNull(clock);
    }

    public Uni<AuthorizedResourcePage<T>> execute(
            AuthorizedResourceQuery authorization,
            AuthorizedResourcePageRequest pageRequest) {
        if (authorization == null || pageRequest == null) {
            return Uni.createFrom().failure(new IllegalArgumentException(
                    "authorization and pageRequest are required"));
        }

        final VerifiedPrincipalContext current;
        try {
            current = currentPrincipalContext.require();
        } catch (RuntimeException failure) {
            return Uni.createFrom().failure(failure);
        }

        if (current.principal().kind() != PrincipalKind.HUMAN
                || !current.principal().isMemberOf(current.tenantId())
                || !current.tenantId().equals(authorization.policyScope().tenantId())
                || !current.tenantId().equals(authorization.resourceScope().tenantId())
                || !current.principal().id().equals(authorization.policyScope().principalId())
                || !current.principal().id().equals(authorization.resourceScope().principalId())) {
            return Uni.createFrom().failure(new SecurityException(
                    "Authorized query is not bound to the current verified HUMAN tenant context"));
        }

        var now = clock.instant();
        if (!authorization.expiresAt().isAfter(now)) {
            return Uni.createFrom().failure(new SecurityException("Authorized query scope has expired"));
        }
        if (pageRequest.pageSize() > authorization.resourceScope().maxPageSize()) {
            return Uni.createFrom().failure(new SecurityException(
                    "Requested page size exceeds the owner-authorized maximum"));
        }

        return repository.execute(authorization, pageRequest)
                .onItem().ifNull().failWith(() -> new IllegalStateException(
                        "Authorized query repository returned null"))
                .map(page -> validatePage(page, pageRequest));
    }

    private AuthorizedResourcePage<T> validatePage(
            AuthorizedResourcePage<T> page,
            AuthorizedResourcePageRequest request) {
        if (page == null) {
            throw new IllegalStateException("Authorized query repository returned null");
        }
        if (page.items().size() > request.pageSize()) {
            throw new SecurityException("Authorized query repository exceeded the requested page bound");
        }
        return page;
    }
}
