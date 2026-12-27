package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authorization.PrincipalKind;
import tech.kayys.numou.security.domain.policy.PolicyDecisionAuditRecord;
import tech.kayys.numou.security.domain.policy.PolicyEvaluationContext;
import tech.kayys.numou.security.domain.policy.PolicyEvaluationResult;
import tech.kayys.numou.security.domain.policy.PolicyEvaluator;
import tech.kayys.numou.security.domain.policy.PolicySubject;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.port.AuthorizationPolicyRepositoryPort;
import tech.kayys.numou.security.spi.port.CurrentPrincipalContextPort;
import tech.kayys.numou.security.spi.port.PolicyDecisionAuditPort;
import tech.kayys.numou.security.spi.port.PolicySubjectResolverPort;

import java.time.Clock;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Orchestrates tenant-scoped policy reads, trusted subject resolution, pure evaluation
 * and durable decision evidence. No caller-supplied identity or tenant is accepted.
 */
public final class PolicyEvaluationService {

    private final CurrentPrincipalContextPort currentPrincipalContext;
    private final PolicySubjectResolverPort subjectResolver;
    private final AuthorizationPolicyRepositoryPort policyRepository;
    private final PolicyDecisionAuditPort auditPort;
    private final PolicyEvaluator evaluator;
    private final Clock clock;

    public PolicyEvaluationService(
            CurrentPrincipalContextPort currentPrincipalContext,
            PolicySubjectResolverPort subjectResolver,
            AuthorizationPolicyRepositoryPort policyRepository,
            PolicyDecisionAuditPort auditPort,
            PolicyEvaluator evaluator,
            Clock clock) {
        this.currentPrincipalContext = Objects.requireNonNull(currentPrincipalContext, "currentPrincipalContext cannot be null");
        this.subjectResolver = Objects.requireNonNull(subjectResolver, "subjectResolver cannot be null");
        this.policyRepository = Objects.requireNonNull(policyRepository, "policyRepository cannot be null");
        this.auditPort = Objects.requireNonNull(auditPort, "auditPort cannot be null");
        this.evaluator = Objects.requireNonNull(evaluator, "evaluator cannot be null");
        this.clock = Objects.requireNonNull(clock, "clock cannot be null");
    }

    public Uni<PolicyEvaluationResult> evaluate(PolicyEvaluationCommand command) {
        Objects.requireNonNull(command, "command cannot be null");

        final VerifiedPrincipalContext verified;
        try {
            verified = currentPrincipalContext.require();
            if (verified.principal().kind() != PrincipalKind.HUMAN
                    || !verified.principal().isMemberOf(verified.tenantId())) {
                return Uni.createFrom().failure(new SecurityException(
                        "General tenant policy evaluation requires a verified HUMAN tenant member"));
            }
        } catch (RuntimeException failure) {
            return Uni.createFrom().failure(failure);
        }

        final var evaluatedAt = clock.instant();
        return subjectResolver.resolve(verified)
                .onItem().ifNull().failWith(() -> new IllegalStateException("Policy subject resolver returned null"))
                .chain(resolved -> {
                    if (resolved == null) {
                        return Uni.createFrom().failure(new IllegalStateException("Policy subject resolver returned null"));
                    }
                    Set<PolicySubject> subjects = new HashSet<>(resolved);
                    subjects.add(PolicySubject.principal(verified.principal().id().value().toString()));
                    if (subjects.stream().anyMatch(Objects::isNull)) {
                        return Uni.createFrom().failure(new IllegalStateException("Policy subject resolver returned a null subject"));
                    }
                    var context = new PolicyEvaluationContext(
                            verified.tenantId(), subjects, command.permission(), command.resource(), evaluatedAt);
                    return policyRepository.findEffective(verified.tenantId(), evaluatedAt)
                            .onItem().ifNull().failWith(() -> new IllegalStateException("Policy repository returned null"))
                            .chain(policies -> {
                                if (policies == null) {
                                    return Uni.createFrom().failure(new IllegalStateException("Policy repository returned null"));
                                }
                                PolicyEvaluationResult result = evaluator.evaluate(context, policies);
                                var audit = PolicyDecisionAuditRecord.from(
                                        verified.tenantId(), verified.principal().id(),
                                        command.permission(), command.resource(), result, evaluatedAt);
                                return auditPort.append(audit)
                                        .replaceWith(result);
                            });
                });
    }
}
