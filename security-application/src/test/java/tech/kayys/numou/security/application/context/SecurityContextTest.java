package tech.kayys.numou.security.application.context;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class SecurityContextTest {
    @Test
    void retainsCorrelationIdAndPreservesLegacyConstructor() {
        UUID tenant = UUID.randomUUID();
        Principal principal = Principal.of(PrincipalId.generate(), "operator", tenant);
        var correlated = new SecurityContext(principal, tenant, Set.of("vault:read"), "127.0.0.1", "trace-123");
        var legacy = new SecurityContext(principal, tenant, Set.of("vault:read"), "127.0.0.1");

        assertEquals("trace-123", correlated.correlationId());
        assertNull(legacy.correlationId());
    }

    @Test
    void rejectsControlCharactersAndOversizedCorrelationIds() {
        UUID tenant = UUID.randomUUID();
        Principal principal = Principal.of(PrincipalId.generate(), "operator", tenant);
        assertThrows(IllegalArgumentException.class, () -> new SecurityContext(
                principal, tenant, Set.of(), "", "bad\ntrace"));
        assertThrows(IllegalArgumentException.class, () -> new SecurityContext(
                principal, tenant, Set.of(), "", "x".repeat(161)));
    }
}
