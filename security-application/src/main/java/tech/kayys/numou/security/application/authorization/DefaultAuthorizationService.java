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
import tech.kayys.numou.security.spi.port.ResourceTypeRegistryPort;
import tech.kayys.numou.security.spi.port.ResourceAuthorizationRequirementPort;

import java.util.Objects;

/**
 * Evaluates tenant-scoped RBAC first. Concrete instances always require resource-level
 * authorization; registered resource types can additionally require it for collection access.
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
    private final ResourceTypeRegistryPort resourceTypeRegistry;
    private final ResourceAuthorizationRequirementPort requirementPort;

    /**
     * Compatibility constructor. Without an explicit requirement policy this
     * service fails closed after RBAC permits; callers should supply the policy.
     */
    public DefaultAuthorizationService(PolicyPort policyPort) {
        this(policyPort, (ResourceAuthorizationPort) null, (ResourceAuthorizationRequirementPort) null);
    }

    /**
     * Compatibility constructor. Supplying an evaluator does not implicitly
     * make every resource require it; the trusted requirement policy still
     * classifies each resource type.
     */
    public DefaultAuthorizationService(
            PolicyPort policyPort,
            ResourceAuthorizationPort resourceAuthorizationPort) {
        this(policyPort, resourceAuthorizationPort, (ResourceAuthorizationRequirementPort) null);
    }

    public DefaultAuthorizationService(
            PolicyPort policyPort,
            ResourceAuthorizationPort resourceAuthorizationPort,
            ResourceAuthorizationRequirementPort requirementPort) {
        this.policyPort = Objects.requireNonNull(policyPort, "policyPort cannot be null");
        this.resourceAuthorizationPort = resourceAuthorizationPort;
        this.resourceTypeRegistry = null;
        this.requirementPort = requirementPort;
    }

    /**
     * Explicit composition for a trusted resource-type registry.
     * A named factory preserves source compatibility for callers passing null
     * to the requirement-policy constructor.
     */
    public static DefaultAuthorizationService withResourceTypeRegistry(
            PolicyPort policyPort,
            ResourceAuthorizationPort resourceAuthorizationPort,
            ResourceTypeRegistryPort resourceTypeRegistry) {
        return new DefaultAuthorizationService(
                policyPort, resourceAuthorizationPort, resourceTypeRegistry, null);
    }

    private DefaultAuthorizationService(
            PolicyPort policyPort,
            ResourceAuthorizationPort resourceAuthorizationPort,
            ResourceTypeRegistryPort resourceTypeRegistry,
            ResourceAuthorizationRequirementPort requirementPort) {
        this.policyPort = Objects.requireNonNull(policyPort, "policyPort cannot be null");
        this.resourceAuthorizationPort = resourceAuthorizationPort;
        this.resourceTypeRegistry = resourceTypeRegistry;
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
            Instance<ResourceTypeRegistryPort> resourceTypeRegistryInstances,
            Instance<ResourceAuthorizationRequirementPort> requirementInstances) {
        this.policyPort = Objects.requireNonNull(policyPort, "policyPort cannot be null");
        this.resourceAuthorizationPort = (resourceAuthorizationInstances != null && resourceAuthorizationInstances.isResolvable())
                ? resourceAuthorizationInstances.get()
                : null;
        this.resourceTypeRegistry = (resourceTypeRegistryInstances != null && resourceTypeRegistryInstances.isResolvable())
                ? resourceTypeRegistryInstances.get()
                : null;
        this.requirementPort = (requirementInstances != null && requirementInstances.isResolvable())
                ? requirementInstances.get()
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

                    boolean concreteInstance = request.resourceId() != null && !request.resourceId().isBlank();
                    boolean registeredCollectionRequiresScope = !concreteInstance
                            && resourceTypeRegistry != null
                            && resourceTypeRegistry.find(request.resourceType())
                                    .map(definition -> definition.instanceScopeRequired())
                                    .orElse(false);
                    boolean policyRequiresScope = !concreteInstance
                            && requirementPort != null
                            && requirementPort.isRequired(request.resourceType());

                    if (concreteInstance || registeredCollectionRequiresScope || policyRequiresScope) {
                        if (resourceAuthorizationPort == null) {
                            return Uni.createFrom().item(AccessDecision.deny(
                                    "Resource-level authorization is required for "
                                            + request.resourceType()
                                            + (concreteInstance ? " instance access" : " collection access")
                                            + ", but no evaluator/policy is configured"));
                        }
                        return resourceAuthorizationPort.evaluate(request);
                    }

                    // A trusted classifier may explicitly declare a collection RBAC-only.
                    // Without a classifier, absence of resource policy must fail closed.
                    if (resourceAuthorizationPort != null) {
                        return resourceAuthorizationPort.evaluate(request);
                    }

                    boolean collectionClassificationAvailable = requirementPort != null
                            || resourceTypeRegistry != null;
                    if (!concreteInstance && collectionClassificationAvailable) {
                        return Uni.createFrom().item(rbacDecision);
                    }

                    return Uni.createFrom().item(AccessDecision.deny(
                            "Resource authorization requirement policy is unavailable or no evaluator is configured"));
                });
    }
}
