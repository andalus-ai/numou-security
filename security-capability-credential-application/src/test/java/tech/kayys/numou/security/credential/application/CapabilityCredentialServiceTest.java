package tech.kayys.numou.security.credential.application;

import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.credential.domain.*;
import tech.kayys.numou.security.credential.spi.*;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class CapabilityCredentialServiceTest {
    private static final Instant NOW = Instant.parse("2026-12-20T00:00:00Z");
    private static final CredentialPurpose PURPOSE = new CredentialPurpose("survey:respondent-session");
    private static final CredentialResource RESOURCE =
            new CredentialResource(UUID.fromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
                    "survey-distribution-link", "link-123");

    @Test
    void issuesOneTimeTokenAndResolvesOnlyForExactBinding() {
        var repository = new MemoryRepository();
        var service = service(repository, 7);
        var issued = service.issue(RESOURCE, PURPOSE, NOW.plusSeconds(300)).await().indefinitely();

        assertTrue(issued.token().startsWith(issued.reference().value() + "."));
        assertFalse(issued.toString().contains(issued.token()));
        var resolved = service.resolve(issued.token(), RESOURCE, PURPOSE).await().indefinitely();
        assertEquals(issued.reference(), resolved.reference());

        var wrongResource = new CredentialResource(RESOURCE.tenantId(), RESOURCE.resourceType(), "another-link");
        assertThrows(InvalidCapabilityCredentialException.class,
                () -> service.resolve(issued.token(), wrongResource, PURPOSE).await().indefinitely());
        assertThrows(InvalidCapabilityCredentialException.class,
                () -> service.resolve(issued.token(), RESOURCE,
                        new CredentialPurpose("survey:other-purpose")).await().indefinitely());
    }

    @Test
    void resolutionUsesPersistedDigestKeyVersionAndRejectsExpiredCredential() {
        var repository = new MemoryRepository();
        var issueService = service(repository, 4);
        var issued = issueService.issue(RESOURCE, PURPOSE, NOW.plusSeconds(60)).await().indefinitely();

        // Rotation changes the active version; the credential remains verifiable using its stored version.
        var rotatedProvider = new TestDigestProvider(9);
        var resolveService = new CapabilityCredentialService(repository, () -> "A".repeat(43),
                rotatedProvider, Clock.fixed(NOW, ZoneOffset.UTC), Duration.ofHours(1));
        assertDoesNotThrow(() -> resolveService.resolve(issued.token(), RESOURCE, PURPOSE).await().indefinitely());

        var expiredService = new CapabilityCredentialService(repository, () -> "A".repeat(43),
                rotatedProvider, Clock.fixed(NOW.plusSeconds(61), ZoneOffset.UTC), Duration.ofHours(1));
        assertThrows(InvalidCapabilityCredentialException.class,
                () -> expiredService.resolve(issued.token(), RESOURCE, PURPOSE).await().indefinitely());
    }

    @Test
    void revocationIsTenantScopedAndIdempotent() {
        var repository = new MemoryRepository();
        var service = service(repository, 1);
        var issued = service.issue(RESOURCE, PURPOSE, NOW.plusSeconds(300)).await().indefinitely();

        assertTrue(service.revoke(RESOURCE.tenantId(), issued.reference()).await().indefinitely());
        assertFalse(repository.find(RESOURCE.tenantId(), issued.reference()).await().indefinitely()
                .orElseThrow().usableAt(NOW.plusSeconds(1)));
        assertTrue(service.revoke(RESOURCE.tenantId(), issued.reference()).await().indefinitely());
        assertFalse(service.revoke(UUID.randomUUID(), issued.reference()).await().indefinitely());
    }

    private static CapabilityCredentialService service(MemoryRepository repository, int keyVersion) {
        return new CapabilityCredentialService(repository, () -> "A".repeat(43),
                new TestDigestProvider(keyVersion), Clock.fixed(NOW, ZoneOffset.UTC), Duration.ofHours(1));
    }

    private static final class TestDigestProvider implements CredentialDigestPort {
        private final int active;
        private TestDigestProvider(int active) { this.active = active; }
        @Override public int activeKeyVersion() { return active; }
        @Override public CredentialDigest digest(String secret, String id, CredentialPurpose purpose,
                                                 CredentialResource resource, int keyVersion) {
            try {
                String input = keyVersion + "|" + id + "|" + resource.tenantId() + "|"
                        + purpose.value() + "|" + resource.resourceType() + "|"
                        + resource.resourceId() + "|" + secret;
                return new CredentialDigest(MessageDigest.getInstance("SHA-256")
                        .digest(input.getBytes(StandardCharsets.UTF_8)));
            } catch (Exception e) { throw new IllegalStateException(e); }
        }
    }

    private static final class MemoryRepository implements CapabilityCredentialRepositoryPort {
        private final Map<CapabilityCredentialId, CapabilityCredential> values = new HashMap<>();
        @Override public Uni<Void> create(CapabilityCredential credential) {
            if (values.putIfAbsent(credential.id(), credential) != null)
                return Uni.createFrom().failure(new IllegalStateException("duplicate credential"));
            return Uni.createFrom().voidItem();
        }
        @Override public Uni<Optional<CapabilityCredential>> find(UUID tenantId, CapabilityCredentialId id) {
            return Uni.createFrom().item(Optional.ofNullable(values.get(id))
                    .filter(value -> value.resource().tenantId().equals(tenantId)));
        }
        @Override public Uni<Boolean> confirmUsable(UUID tenantId, CapabilityCredentialId id, Instant now) {
            return find(tenantId, id).map(found -> found.map(value -> value.usableAt(now)).orElse(false));
        }
        @Override public Uni<Boolean> revoke(UUID tenantId, CapabilityCredentialId id, Instant at) {
            CapabilityCredential value = values.get(id);
            if (value == null || !value.resource().tenantId().equals(tenantId))
                return Uni.createFrom().item(false);
            values.put(id, value.revokeAt(at));
            return Uni.createFrom().item(true);
        }
    }
}
