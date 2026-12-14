package tech.kayys.numou.security.vault.spi;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.vault.domain.SecretId;
import tech.kayys.numou.security.vault.domain.VaultId;
import tech.kayys.numou.security.vault.domain.VaultOperation;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class VaultAccessRequestTest {
    @Test
    void carriesCorrelationIdAndKeepsLegacyConstructor() {
        UUID tenant = UUID.randomUUID();
        Principal principal = Principal.of(PrincipalId.generate(), "operator", tenant);
        var correlated = new VaultAccessRequest(tenant, principal, Set.of(), VaultId.generate(),
                SecretId.generate(), VaultOperation.READ, Optional.empty(), "trace-123");
        var legacy = new VaultAccessRequest(tenant, principal, Set.of(), VaultId.generate(),
                SecretId.generate(), VaultOperation.READ, Optional.empty());

        assertEquals("trace-123", correlated.correlationId());
        assertNull(legacy.correlationId());
    }

    @Test
    void rejectsInvalidCorrelationMetadata() {
        UUID tenant = UUID.randomUUID();
        Principal principal = Principal.of(PrincipalId.generate(), "operator", tenant);
        assertThrows(IllegalArgumentException.class, () -> new VaultAccessRequest(tenant, principal,
                Set.of(), VaultId.generate(), SecretId.generate(), VaultOperation.READ,
                Optional.empty(), "bad\rtrace"));
        assertThrows(IllegalArgumentException.class, () -> new VaultAccessRequest(tenant, principal,
                Set.of(), VaultId.generate(), SecretId.generate(), VaultOperation.READ,
                Optional.empty(), "x".repeat(161)));
    }
}
