package tech.kayys.numou.security.spi.context;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.time.Instant;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class PlatformAuthorizationContractTest {
    @Test
    void acceptsOnlyExplicitPlatformPrincipalKind() {
        var platform = Principal.platform(PrincipalId.generate(), "platform-operator");
        assertDoesNotThrow(() -> new VerifiedPlatformPrincipalContext(
                platform, "numou-platform-issuer", Instant.now(), "auth-evidence:123"));

        var humanWithoutMembership = Principal.human(PrincipalId.generate(), "human", Set.of());
        assertThrows(IllegalArgumentException.class, () -> new VerifiedPlatformPrincipalContext(
                humanWithoutMembership, "issuer", Instant.now(), "evidence"));

        var service = Principal.service(PrincipalId.generate(), "batch-worker");
        assertThrows(IllegalArgumentException.class, () -> new VerifiedPlatformPrincipalContext(
                service, "issuer", Instant.now(), "evidence"));
    }

    @Test
    void rejectsMissingPlatformProvenance() {
        var platform = Principal.platform(PrincipalId.generate(), "platform-operator");
        assertThrows(IllegalArgumentException.class, () -> new VerifiedPlatformPrincipalContext(
                platform, " ", Instant.now(), "evidence"));
        assertThrows(IllegalArgumentException.class, () -> new VerifiedPlatformPrincipalContext(
                platform, "issuer", Instant.now(), " "));
    }

    @Test
    void platformRequestRequiresExactNonTenantResourceTuple() {
        var request = new PlatformAccessRequest(
                "accounting.standard.issued", "accounting-standard-release", "psak-118-2027");
        assertEquals("accounting.standard.issued", request.permission());
        assertThrows(IllegalArgumentException.class,
                () -> new PlatformAccessRequest(" ", "accounting-standard-release", "id"));
        assertThrows(IllegalArgumentException.class,
                () -> new PlatformAccessRequest("permission", "type", " "));
    }
}
