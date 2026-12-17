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
import tech.kayys.numou.security.spi.port.ResourceAuthorizationRequirementPort;

import java.util.Objects;

/**
 * Default authorization orchestration.
 *
 * <p>RBAC is necessary but not always sufficient. A trusted resource-policy
 * requirement must explicitly classify a resource as RBAC-only; otherwise
 * resource authorization is mandatory and absence of the evaluator is a denial.
 */
@ApplicationScoped
public class DefaultAuthorizationService implements AuthorizationService, AuthorizationServicePort {

    private final PolicyPort policyPort;
    private final ResourceAuthorizationPort resourceAuthorizationPort;
    private final ResourceAuthorizationRequirementPort requirementPort;

    /**
     * Compatibility constructor. Without an explicit requirement policy this
     * service fails closed after RBAC permits; callers should supply the policy.
     */
    public DefaultAuthorizationService(PolicyPort policyPort) {
        this(policyPort, null, null);
    }

    /**
     * Compatibility constructor. Supplying an evaluator does not implicitly
     * make every resource require it; the trusted requirement policy still
     * classifies each resource type.
     */
    public DefaultAuthorizationService(
            PolicyPort policyPort,
            ResourceAuthorizationPort resourceAuthorizationPort) {
        this(policyPort, resourceAuthorizationPort, null);
    }

    public DefaultAuthorizationService(
            PolicyPort policyPort,
            ResourceAuthorizationPort resourceAuthorizationPort,
            ResourceAuthorizationRequirementPort requirementPort) {
        this.policyPort = Objects.requireNonNull(policyPort, "policyPort cannot be null");
        this.resourceAuthorizationPort = resourceAuthorizationPort;
        this.requirementPort = requirementPort;
    }

    /**
     * The requirement policy is a mandatory CDI dependency: a consuming
     * application without one must fail during bean resolution/startup rather
     * than serving requests with an implicit RBAC-only fallback.
     */
    @Inject
    public DefaultAuthorizationService(
            PolicyPort policyPort,
            Instance<ResourceAuthorizationPort> resourceAuthorizationInstances,
            ResourceAuthorizationRequirementPort requirementPort) {
        this(
                policyPort,
                resolve(resourceAuthorizationInstances),
                Objects.requireNonNull(requirementPort, "requirementPort cannot be null"));
    }

    private static <T> T resolve(Instance<T> instances) {
        return instances != null && instances.isResolvable() ? instances.get() : null;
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

                    if (requirementPort == null) {
                        return Uni.createFrom().item(AccessDecision.deny(
                                "Resource authorization requirement policy is unavailable"));
                    }

                    // Exceptions from the trusted requirement policy propagate as failed Uni:
                    // they never become an allow decision.
                    if (!requirementPort.isRequired(request.resourceType())) {
                        return Uni.createFrom().item(rbacDecision);
                    }

                    if (resourceAuthorizationPort == null) {
                        return Uni.createFrom().item(AccessDecision.deny(
                                "Resource authorization is required but no evaluator is available"));
                    }

                    return resourceAuthorizationPort.evaluate(request);
                });
    }
}
