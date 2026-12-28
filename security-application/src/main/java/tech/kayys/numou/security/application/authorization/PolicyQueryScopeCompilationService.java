package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authorization.PrincipalKind;
import tech.kayys.numou.security.domain.policy.PolicyDecisionAuditRecord;
import tech.kayys.numou.security.domain.policy.PolicyEvaluationResult;
import tech.kayys.numou.security.domain.policy.PolicyQueryEvaluator;
import tech.kayys.numou.security.domain.policy.PolicyResource;
import tech.kayys.numou.security.domain.policy.PolicySubject;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.port.AuthorizationPolicyRepositoryPort;
import tech.kayys.numou.security.spi.port.CurrentPrincipalContextPort;
import tech.kayys.numou.security.spi.port.PolicyDecisionAuditPort;
import tech.kayys.numou.security.spi.port.PolicyQueryScopeProviderPort;
import tech.kayys.numou.security.spi.port.PolicySubjectResolverPort;
import tech.kayys.numou.security.spi.query.PolicyQueryScope;

import java.time.Clock;
import java.time.Duration;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Security-owned implementation of the policy collection-scope compiler.
 * It derives identity exclusively from the verified execution context.
 */
public final class PolicyQueryScopeCompilationService implements PolicyQueryScopeProviderPort {

    private static final Duration MAX_SCOPE_LIFETIME = Duration.ofMinutes(5);

    private final CurrentPrincipalContextPort currentPrincipalContext;
    private final PolicySubjectResolverPort subjectResolver;
    private final AuthorizationPolicyRepositoryPort policyRepository;
    private final PolicyDecisionAuditPort auditPort;
    private final PolicyQueryEvaluator evaluator;
    private final Clock clock;

    public PolicyQueryScopeCompilationService(
            CurrentPrincipalContextPort currentPrincipalContext,
            PolicySubjectResolverPort subjectResolver,
            AuthorizationPolicyRepositoryPort policyRepository,
            PolicyDecisionAuditPort auditPort,
            PolicyQueryEvaluator evaluator,
            Clock clock) {
        this.currentPrincipalContext = Objects.requireNonNull(currentPrincipalContext);
        this.subjectResolver = Objects.requireNonNull(subjectResolver);
        this.policyRepository = Objects.requireNonNull(policyRepository);
        this.auditPort = Objects.requireNonNull(auditPort);
        this.evaluator = Objects.requireNonNull(evaluator);
        this.clock = Objects.requireNonNull(clock);
    }

    @Override
    public Uni<PolicyQueryScope> compileScope(
            VerifiedPrincipalContext suppliedContext, String resourceType,
            tech.kayys.numou.security.domain.valueobject.ActionType action) {
        if (suppliedContext == null || resourceType == null || resourceType.isBlank() || action == null) {
            return Uni.createFrom().failure(new IllegalArgumentException("Verified context, resource type and action are required"));
        }

        final VerifiedPrincipalContext verified;
        try {
            verified = currentPrincipalContext.require();
            if (!verified.equals(suppliedContext)
                    || verified.principal().kind() != PrincipalKind.HUMAN
                    || !verified.principal().isMemberOf(verified.tenantId())) {
                return Uni.createFrom().failure(new SecurityException(
                        "Policy query compilation requires the current verified HUMAN tenant member"));
            }
        } catch (RuntimeException failure) {
            return Uni.createFrom().failure(failure);
        }

        final var evaluatedAt = clock.instant();
        final String normalizedType = resourceType.trim().toLowerCase(java.util.Locale.ROOT);
        return subjectResolver.resolve(verified)
                .onItem().ifNull().failWith(() -> new IllegalStateException("Policy subject resolver returned null"))
                .chain(resolved -> {
                    if (resolved == null) return Uni.createFrom().failure(new IllegalStateException("Policy subject resolver returned null"));
                    Set<PolicySubject> subjects = new HashSet<>(resolved);
                    if (subjects.contains(null)) return Uni.createFrom().failure(new IllegalStateException("Policy subject resolver returned a null subject"));
                    subjects.add(PolicySubject.principal(verified.principal().id().value().toString()));
                    return policyRepository.findEffective(verified.tenantId(), evaluatedAt)
                            .onItem().ifNull().failWith(() -> new IllegalStateException("Policy repository returned null"))
                            .chain(policies -> {
                                if (policies == null) return Uni.createFrom().failure(new IllegalStateException("Policy repository returned null"));
                                var result = evaluator.evaluate(verified.tenantId(), subjects,
                                        normalizedType, action, evaluatedAt, policies);
                                var permission = tech.kayys.numou.security.domain.authorization.Permission.of(action, normalizedType);
                                var auditResult = result.allowed()
                                        ? PolicyEvaluationResult.allow(result.matchedRuleIds())
                                        : PolicyEvaluationResult.deny(result.reason(), result.matchedRuleIds());
                                var audit = PolicyDecisionAuditRecord.from(verified.tenantId(),
                                        verified.principal().id(), permission,
                                        PolicyResource.resourceType(normalizedType), auditResult, evaluatedAt);
                                return auditPort.append(audit).chain(() -> {
                                    if (!result.allowed()) {
                                        return Uni.createFrom().failure(new SecurityException(
                                                "No effective collection policy grant for " + normalizedType + "." + action.name().toLowerCase(java.util.Locale.ROOT)));
                                    }
                                    var expiresAt = evaluatedAt.plus(MAX_SCOPE_LIFETIME);
                                    if (result.nextBoundary() != null && result.nextBoundary().isBefore(expiresAt)) {
                                        expiresAt = result.nextBoundary();
                                    }
                                    if (!expiresAt.isAfter(evaluatedAt)) {
                                        return Uni.createFrom().failure(new SecurityException("Policy query scope has no remaining validity"));
                                    }
                                    try {
                                        return Uni.createFrom().item(new PolicyQueryScope(
                                                UUID.randomUUID(), verified.tenantId(), verified.principal().id(),
                                                normalizedType, action, result.typeWideAllow(),
                                                result.allowedResourceIds(), result.deniedResourceIds(), expiresAt));
                                    } catch (RuntimeException invalidScope) {
                                        return Uni.createFrom().failure(invalidScope);
                                    }
                                });
                            });
                });
    }
}
