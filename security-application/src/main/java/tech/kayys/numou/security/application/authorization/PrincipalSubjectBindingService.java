package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tech.kayys.numou.security.domain.authorization.PrincipalKind;
import tech.kayys.numou.security.domain.authorization.PrincipalSubjectBinding;
import tech.kayys.numou.security.spi.port.CanonicalSubjectBindingVerifierPort;
import tech.kayys.numou.security.spi.port.CurrentPrincipalContextPort;
import tech.kayys.numou.security.spi.port.PrincipalSubjectBindingRepositoryPort;
import java.time.Clock;
import java.util.Objects;
import java.util.UUID;

/** Coordinates binding lifecycle using verified Security context and Identity-owned subject verification. */
@ApplicationScoped
public class PrincipalSubjectBindingService {
    private final CurrentPrincipalContextPort contextPort;
    private final CanonicalSubjectBindingVerifierPort verifier;
    private final PrincipalSubjectBindingRepositoryPort repository;
    private final Clock clock;

    @Inject
    public PrincipalSubjectBindingService(CurrentPrincipalContextPort contextPort,
            CanonicalSubjectBindingVerifierPort verifier, PrincipalSubjectBindingRepositoryPort repository) {
        this(contextPort, verifier, repository, Clock.systemUTC());
    }

    PrincipalSubjectBindingService(CurrentPrincipalContextPort contextPort,
            CanonicalSubjectBindingVerifierPort verifier, PrincipalSubjectBindingRepositoryPort repository, Clock clock) {
        this.contextPort = Objects.requireNonNull(contextPort);
        this.verifier = Objects.requireNonNull(verifier);
        this.repository = Objects.requireNonNull(repository);
        this.clock = Objects.requireNonNull(clock);
    }

    public Uni<PrincipalSubjectBinding> bind(UUID subjectId, String subjectType, String oneTimeBindingProof) {
        var context = contextPort.require();
        if (context.principal().kind() != PrincipalKind.HUMAN
                || !context.principal().isMemberOf(context.tenantId())) {
            return Uni.createFrom().failure(new IllegalStateException(
                    "Binding requires a verified HUMAN principal in the verified tenant"));
        }
        if (oneTimeBindingProof == null || oneTimeBindingProof.isBlank()) {
            return Uni.createFrom().failure(new IllegalArgumentException("A one-time Identity binding proof is required"));
        }
        return verifier.verify(context.tenantId(), subjectId, subjectType, oneTimeBindingProof).onItem().transformToUni(verified -> {
            if (!context.tenantId().equals(verified.tenantId())
                    || !subjectId.equals(verified.subjectId())
                    || !subjectType.equals(verified.subjectType())) {
                return Uni.createFrom().failure(new IllegalStateException(
                        "Canonical subject verifier returned a mismatched tenant or subject"));
            }
            var createdAt = clock.instant().isBefore(verified.verifiedAt()) ? verified.verifiedAt() : clock.instant();
            var binding = PrincipalSubjectBinding.verified(context.tenantId(), context.principal().id(),
                    verified.subjectId(), verified.subjectType(), verified.verificationReference(),
                    verified.verifiedAt(), createdAt);
            return repository.createIfAbsent(binding);
        });
    }

    public Uni<Boolean> revoke(UUID bindingId) {
        var context = contextPort.require();
        if (context.principal().kind() != PrincipalKind.HUMAN
                || !context.principal().isMemberOf(context.tenantId())) {
            return Uni.createFrom().failure(new IllegalStateException(
                    "Revocation requires a verified HUMAN principal in the verified tenant"));
        }
        return repository.findById(context.tenantId(), bindingId).onItem().transformToUni(found -> {
            var binding = found.orElseThrow(() -> new IllegalArgumentException("Subject binding not found"));
            if (!binding.principalId().equals(context.principal().id())) {
                return Uni.createFrom().failure(new IllegalStateException("A principal may revoke only its own binding"));
            }
            if (!binding.active()) return Uni.createFrom().item(true);
            var revoked = binding.revoke(clock.instant());
            return repository.replaceIfVersion(context.tenantId(), revoked, binding.version());
        });
    }
}
