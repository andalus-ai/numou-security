package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/** Identity-owned verification boundary; confirms canonical subject and tenant association, not authorization. */
public interface CanonicalSubjectBindingVerifierPort {
    Uni<VerifiedCanonicalSubject> verify(TenantId tenantId, UUID subjectId, String subjectType, String oneTimeBindingProof);

    record VerifiedCanonicalSubject(TenantId tenantId, UUID subjectId, String subjectType,
            String verificationReference, Instant verifiedAt) {
        public VerifiedCanonicalSubject {
            Objects.requireNonNull(tenantId);
            Objects.requireNonNull(subjectId);
            Objects.requireNonNull(subjectType);
            Objects.requireNonNull(verificationReference);
            Objects.requireNonNull(verifiedAt);
        }
    }
}
