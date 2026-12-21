package tech.kayys.numou.security.domain.authorization;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import java.time.Instant;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

class PrincipalSubjectBindingTest {
    private final Instant now = Instant.parse("2026-12-21T00:00:00Z");

    @Test void createsVerifiedBinding() {
        var binding = PrincipalSubjectBinding.verified(TenantId.of(UUID.randomUUID()),
                PrincipalId.generate(), UUID.randomUUID(), "person", "identity-check:123", now, now);
        assertTrue(binding.active());
        assertEquals(0, binding.version());
    }

    @Test void rejectsUnknownSubjectTypesAndInvalidEvidence() {
        assertThrows(IllegalArgumentException.class, () -> PrincipalSubjectBinding.verified(
                TenantId.of(UUID.randomUUID()), PrincipalId.generate(), UUID.randomUUID(),
                "service", "verified", now, now));
        assertThrows(IllegalArgumentException.class, () -> PrincipalSubjectBinding.verified(
                TenantId.of(UUID.randomUUID()), PrincipalId.generate(), UUID.randomUUID(),
                "person", " ", now, now));
    }

    @Test void revocationIsMonotonicAndIdempotent() {
        var binding = PrincipalSubjectBinding.verified(TenantId.of(UUID.randomUUID()),
                PrincipalId.generate(), UUID.randomUUID(), "organization", "identity-check:456", now, now);
        var revoked = binding.revoke(now.plusSeconds(10));
        assertFalse(revoked.active());
        assertEquals(1, revoked.version());
        assertSame(revoked, revoked.revoke(now.plusSeconds(20)));
        assertThrows(IllegalArgumentException.class, () -> binding.revoke(now.minusSeconds(1)));
    }
}
