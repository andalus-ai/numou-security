package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import tech.kayys.numou.security.domain.authorization.AccessDecision;
import tech.kayys.numou.security.domain.authorization.AccessRequest;
import tech.kayys.numou.security.domain.authorization.PermissionEvaluator;
import tech.kayys.numou.security.spi.port.PolicyPort;
import tech.kayys.numou.security.spi.port.AuthorizationServicePort;
import tech.kayys.numou.security.spi.port.ResourceAuthorizationPort;

import java.util.Objects;

/**
 * Default implementation of {@link AuthorizationService} (security02.md §P3-06).
 *
 * <p>Evaluates tenant-scoped RBAC first. Requests naming a concrete resource instance
 * additionally require resource-level authorization. The absence of that evaluator
 * is a denial, never an implicit grant to every instance in the tenant.
 */
@ApplicationScoped
public class DefaultAuthorizationService implements AuthorizationService, AuthorizationServicePort {

    private final PolicyPort policyPort;
    private final ResourceAuthorizationPort resourceAuthorizationPort;

    public DefaultAuthorizationService(PolicyPort policyPort) {
        this(policyPort, (ResourceAuthorizationPort) null);
    }

    public DefaultAuthorizationService(
            PolicyPort policyPort,
            ResourceAuthorizationPort resourceAuthorizationPort) {
        this.policyPort = Objects.requireNonNull(policyPort, "policyPort cannot be null");
        this.resourceAuthorizationPort = resourceAuthorizationPort;
    }

    @Inject
    public DefaultAuthorizationService(
            PolicyPort policyPort,
            Instance<ResourceAuthorizationPort> resourceAuthorizationInstances) {
        this.policyPort = Objects.requireNonNull(policyPort, "policyPort cannot be null");
        this.resourceAuthorizationPort = (resourceAuthorizationInstances != null && resourceAuthorizationInstances.isResolvable())
                ? resourceAuthorizationInstances.get()
                : null;
    }

    @Override
    public Uni<AccessDecision> authorize(AccessRequest request) {
        Objects.requireNonNull(request, "request cannot be null");

        return policyPort
                .permissionsFor(request.principal(), request.tenantId())
                .chain(permissions -> {
                    var rbacDecision = PermissionEvaluator.with(permissions).decide(request);
                    if (!rbacDecision.allowed()) {
                        return Uni.createFrom().item(rbacDecision);
                    }

                    // A type-level permission is sufficient for collection operations only.
                    // Once a caller names an instance, an explicit resource policy must decide.
                    if (request.resourceId() != null && !request.resourceId().isBlank()) {
                        if (resourceAuthorizationPort == null) {
                            return Uni.createFrom().item(AccessDecision.deny(
                                    "Resource-level authorization is required for "
                                            + request.resourceType() + " instance access, but no policy is configured"));
                        }
                        return resourceAuthorizationPort.evaluate(request);
                    }

                    // Preserve optional ABAC evaluation for collection-level requests when configured.
                    if (resourceAuthorizationPort != null) {
                        return resourceAuthorizationPort.evaluate(request);
                    }
                    return Uni.createFrom().item(rbacDecision);
                });
    }
}
