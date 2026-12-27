package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authorization.Permission;
import tech.kayys.numou.security.domain.authorization.PrincipalKind;
import tech.kayys.numou.security.domain.policy.PolicyResource;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.port.CurrentPrincipalContextPort;
import tech.kayys.numou.security.spi.port.ResourceQueryScopeProviderPort;
import tech.kayys.numou.security.spi.port.ResourceTypeRegistryPort;
import tech.kayys.numou.security.spi.query.ResourceQueryScope;
import tech.kayys.numou.security.spi.query.ResourceQueryScopeKind;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * Issues bounded, short-lived collection query scopes after both general
 * policy authorization and resource-owner scope compilation succeed.
 */
public final class ResourceQueryAuthorizationService {

    private static final Duration MAX_SCOPE_LIFETIME = Duration.ofMinutes(5);

    private final CurrentPrincipalContextPort currentPrincipalContext;
    private final ResourceTypeRegistryPort resourceTypeRegistry;
    private final ResourceQueryScopeProviderPort scopeProvider;
    private final PolicyEvaluationService policyEvaluation;
    private final Clock clock;

    public ResourceQueryAuthorizationService(
            CurrentPrincipalContextPort currentPrincipalContext,
            ResourceTypeRegistryPort resourceTypeRegistry,
            ResourceQueryScopeProviderPort scopeProvider,
            PolicyEvaluationService policyEvaluation,
            Clock clock) {
        this.currentPrincipalContext = Objects.requireNonNull(currentPrincipalContext, "currentPrincipalContext cannot be null");
        this.resourceTypeRegistry = Objects.requireNonNull(resourceTypeRegistry, "resourceTypeRegistry cannot be null");
        this.scopeProvider = Objects.requireNonNull(scopeProvider, "scopeProvider cannot be null");
        this.policyEvaluation = Objects.requireNonNull(policyEvaluation, "policyEvaluation cannot be null");
        this.clock = Objects.requireNonNull(clock, "clock cannot be null");
    }

    public Uni<ResourceQueryScope> authorize(ResourceQueryAuthorizationCommand command) {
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

        var evaluatedAt = clock.instant();
        var permission = Permission.of(command.resourceType(), command.action().name());
        var policyCommand = new PolicyEvaluationCommand(
                permission, PolicyResource.resourceType(command.resourceType()));

        // Do not create/persist an owner scope unless the general policy gate allows.
        return policyEvaluation.evaluate(policyCommand)
                .chain(decision -> {
                    if (!decision.allowed()) {
                        return Uni.createFrom().failure(new SecurityException(
                                "General policy denied collection query: " + decision.reason()));
                    }
                    return scopeProvider.createScope(
                                    verified, command.resourceType(), command.action(), command.requestedPageSize())
                            .onItem().ifNull().failWith(() ->
                                    new IllegalStateException("Resource query scope provider returned null"))
                            .map(scope -> {
                                validateScope(scope, verified, command,
                                        definition.ownerCapability(), definition.instanceScopeRequired(), clock.instant());
                                return scope;
                            });
                });
    }

    private void validateScope(
            ResourceQueryScope scope,
            VerifiedPrincipalContext verified,
            ResourceQueryAuthorizationCommand command,
            String ownerCapability,
            boolean instanceScopeRequired,
            Instant evaluatedAt) {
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
        if (!scope.expiresAt().isAfter(evaluatedAt)) {
            throw new SecurityException("Resource query scope is expired");
        }
        if (scope.expiresAt().isAfter(evaluatedAt.plus(MAX_SCOPE_LIFETIME))) {
            throw new SecurityException("Resource query scope exceeds the maximum lifetime");
        }
        if (scope.maxPageSize() < command.requestedPageSize()) {
            throw new SecurityException("Requested page size exceeds authorized query scope");
        }
        if (instanceScopeRequired && scope.kind() != ResourceQueryScopeKind.RESTRICTED) {
            throw new SecurityException("Resource type requires an instance-restricted collection scope");
        }
    }
}
