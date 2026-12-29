package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authorization.AccessDecision;
import tech.kayys.numou.security.domain.authorization.AccessRequest;
import tech.kayys.numou.security.domain.authorization.Permission;
import tech.kayys.numou.security.domain.authorization.PrincipalKind;
import tech.kayys.numou.security.domain.policy.PolicyEvaluationResult;
import tech.kayys.numou.security.domain.policy.PolicyResource;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.port.CurrentPrincipalContextPort;
import tech.kayys.numou.security.spi.port.ResourceAuthorizationPort;

import java.util.Objects;

/**
 * Decorates the resource owner's existing authorization evaluator with the
 * Security-owned general policy decision.
 *
 * <p>The owner evaluator runs first and remains authoritative for existence,
 * tenant ownership, lifecycle and resource attributes. A policy ALLOW can
 * never bypass an owner denial. The general policy is then evaluated against
 * the verified current HUMAN principal and the same concrete resource.
 *
 * <p>This adapter deliberately rejects collection requests. A boolean policy
 * decision is not a database query predicate and must never authorize an
 * unbounded collection read.
 */
public final class PolicyEnforcingResourceAuthorizationPort implements ResourceAuthorizationPort {

    private final ResourceAuthorizationPort ownerAuthorization;
    private final PolicyEvaluationService policyEvaluation;
    private final CurrentPrincipalContextPort currentPrincipalContext;

    public PolicyEnforcingResourceAuthorizationPort(
            ResourceAuthorizationPort ownerAuthorization,
            PolicyEvaluationService policyEvaluation,
            CurrentPrincipalContextPort currentPrincipalContext) {
        this.ownerAuthorization = Objects.requireNonNull(ownerAuthorization, "ownerAuthorization cannot be null");
        this.policyEvaluation = Objects.requireNonNull(policyEvaluation, "policyEvaluation cannot be null");
        this.currentPrincipalContext = Objects.requireNonNull(currentPrincipalContext, "currentPrincipalContext cannot be null");
    }

    @Override
    public Uni<AccessDecision> evaluate(AccessRequest request) {
        Objects.requireNonNull(request, "request cannot be null");

        if (request.resourceId().isBlank()) {
            return Uni.createFrom().item(AccessDecision.deny(
                    "Collection authorization requires a bounded query-scope contract"));
        }

        final VerifiedPrincipalContext verified;
        try {
            verified = currentPrincipalContext.require();
        } catch (RuntimeException failure) {
            return Uni.createFrom().failure(failure);
        }

        if (verified.principal().kind() != PrincipalKind.HUMAN
                || !verified.principal().isMemberOf(verified.tenantId())
                || !verified.tenantId().equals(request.tenantId())
                || !verified.principal().equals(request.principal())) {
            return Uni.createFrom().failure(new SecurityException(
                    "Access request does not match the verified HUMAN principal and tenant context"));
        }

        return ownerAuthorization.evaluate(request)
                .onItem().ifNull().failWith(() ->
                        new IllegalStateException("Resource owner authorization returned null"))
                .chain(ownerDecision -> {
                    if (!ownerDecision.allowed()) {
                        return Uni.createFrom().item(ownerDecision);
                    }

                    var command = new PolicyEvaluationCommand(
                            Permission.of(request.resourceType(), request.action().name()),
                            PolicyResource.resourceInstance(request.resourceType(), request.resourceId()));
                    return policyEvaluation.evaluate(command)
                            .map(this::toAccessDecision);
                });
    }

    private AccessDecision toAccessDecision(PolicyEvaluationResult result) {
        if (result.allowed()) {
            return AccessDecision.allow("Resource owner and general authorization policy allowed access");
        }
        return AccessDecision.deny("General authorization policy denied access: " + result.reason());
    }
}
