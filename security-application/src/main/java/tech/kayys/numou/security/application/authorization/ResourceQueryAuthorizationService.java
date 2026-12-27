package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authorization.PrincipalKind;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.port.CurrentPrincipalContextPort;
import tech.kayys.numou.security.spi.port.PolicyQueryScopeProviderPort;
import tech.kayys.numou.security.spi.port.ResourceQueryScopeProviderPort;
import tech.kayys.numou.security.spi.port.ResourceTypeRegistryPort;
import tech.kayys.numou.security.spi.query.AuthorizedResourceQuery;
import tech.kayys.numou.security.spi.query.PolicyQueryScope;
import tech.kayys.numou.security.spi.query.ResourceQueryScope;
import tech.kayys.numou.security.spi.query.ResourceQueryScopeKind;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * Issues bounded collection authorization only when both the Security policy
 * compiler and the resource-owning capability provide matching query scopes.
 */
public final class ResourceQueryAuthorizationService {

    private static final Duration MAX_SCOPE_LIFETIME = Duration.ofMinutes(5);

    private final CurrentPrincipalContextPort currentPrincipalContext;
    private final ResourceTypeRegistryPort resourceTypeRegistry;
    private final PolicyQueryScopeProviderPort policyScopeProvider;
    private final ResourceQueryScopeProviderPort resourceScopeProvider;
    private final Clock clock;

    public ResourceQueryAuthorizationService(
            CurrentPrincipalContextPort currentPrincipalContext,
            ResourceTypeRegistryPort resourceTypeRegistry,
            PolicyQueryScopeProviderPort policyScopeProvider,
            ResourceQueryScopeProviderPort resourceScopeProvider,
            Clock clock) {
        this.currentPrincipalContext = Objects.requireNonNull(currentPrincipalContext, "currentPrincipalContext cannot be null");
        this.resourceTypeRegistry = Objects.requireNonNull(resourceTypeRegistry, "resourceTypeRegistry cannot be null");
        this.policyScopeProvider = Objects.requireNonNull(policyScopeProvider, "policyScopeProvider cannot be null");
        this.resourceScopeProvider = Objects.requireNonNull(resourceScopeProvider, "resourceScopeProvider cannot be null");
        this.clock = Objects.requireNonNull(clock, "clock cannot be null");
    }

    public Uni<AuthorizedResourceQuery> authorize(ResourceQueryAuthorizationCommand command) {
        Objects.requireNonNull(command, "command cannot be null");

        final VerifiedPrincipalContext verified;
        try {
            verified = currentPrincipalContext.require();
        } catch (RuntimeException failure) {
            return Uni.createFrom().failure(failure);
        }

        if (verified.principal().kind() != PrincipalKind.HUMAN
                || !verified.principal().isMemberOf(verified.tenantId())) {
            return Uni.createFrom().failure(new SecurityException(
                    "Collection authorization requires a verified HUMAN tenant member"));
        }

        var definition = resourceTypeRegistry.find(command.resourceType())
                .orElseThrow(() -> new SecurityException(
                        "Unregistered resource type cannot be queried: " + command.resourceType()));

        return policyScopeProvider.compileScope(verified, command.resourceType(), command.action())
                .onItem().ifNull().failWith(() ->
                        new IllegalStateException("Policy query scope provider returned null"))
                .chain(policyScope -> {
                    validatePolicyScope(policyScope, verified, command);
                    return resourceScopeProvider.createScope(
                                    verified, command.resourceType(), command.action(), command.requestedPageSize())
                            .onItem().ifNull().failWith(() ->
                                    new IllegalStateException("Resource query scope provider returned null"))
                            .map(resourceScope -> {
                                validateResourceScope(resourceScope, verified, command,
                                        definition.ownerCapability(), definition.instanceScopeRequired());
                                // The owner scope may take time to compile; re-check policy scope at handoff.
                                validateExpiry(policyScope.expiresAt(), clock.instant());
                                return new AuthorizedResourceQuery(policyScope, resourceScope);
                            });
                });
    }

    private void validatePolicyScope(
            PolicyQueryScope scope,
            VerifiedPrincipalContext verified,
            ResourceQueryAuthorizationCommand command) {
        if (scope == null) {
            throw new IllegalStateException("Policy query scope provider returned null");
        }
        if (!scope.tenantId().equals(verified.tenantId())
                || !scope.principalId().equals(verified.principal().id())
                || !scope.resourceType().equals(command.resourceType())
                || scope.action() != command.action()) {
            throw new SecurityException("Policy query scope does not match verified request context");
        }
        validateExpiry(scope.expiresAt(), clock.instant());
    }

    private void validateResourceScope(
            ResourceQueryScope scope,
            VerifiedPrincipalContext verified,
            ResourceQueryAuthorizationCommand command,
            String ownerCapability,
            boolean instanceScopeRequired) {
        if (scope == null) {
            throw new IllegalStateException("Resource query scope provider returned null");
        }
        if (!scope.tenantId().equals(verified.tenantId())
                || !scope.principalId().equals(verified.principal().id())
                || !scope.resourceType().equals(command.resourceType())
                || !scope.ownerCapability().equals(ownerCapability)
                || scope.action() != command.action()) {
            throw new SecurityException("Resource query scope does not match verified request context");
        }
        validateExpiry(scope.expiresAt(), clock.instant());
        if (scope.maxPageSize() < command.requestedPageSize()) {
            throw new SecurityException("Requested page size exceeds authorized query scope");
        }
        if (instanceScopeRequired && scope.kind() != ResourceQueryScopeKind.RESTRICTED) {
            throw new SecurityException("Resource type requires an instance-restricted collection scope");
        }
    }

    private void validateExpiry(Instant expiresAt, Instant now) {
        if (!expiresAt.isAfter(now)) {
            throw new SecurityException("Query authorization scope is expired");
        }
        if (expiresAt.isAfter(now.plus(MAX_SCOPE_LIFETIME))) {
            throw new SecurityException("Query authorization scope exceeds the maximum lifetime");
        }
    }
}
