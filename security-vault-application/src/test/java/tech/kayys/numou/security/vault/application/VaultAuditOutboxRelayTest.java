package tech.kayys.numou.security.vault.application;

import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.vault.spi.VaultAuditOutboxEvent;
import tech.kayys.numou.security.vault.spi.VaultAuditOutboxPort;
import tech.kayys.numou.security.vault.spi.VaultAuditPublisherPort;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class VaultAuditOutboxRelayTest {
    private static final Instant NOW = Instant.parse("2026-12-16T01:00:00Z");
    private static final String WORKER = "vault-relay-1";

    @Test
    void acknowledgesPublishedEventUsingInjectedClock() {
        var outbox = mock(VaultAuditOutboxPort.class);
        var publisher = mock(VaultAuditPublisherPort.class);
        var event = event(1);
        when(outbox.claimDue(WORKER, NOW, NOW.plusSeconds(30), 10))
                .thenReturn(Uni.createFrom().item(List.of(event)));
        when(publisher.publish(event)).thenReturn(Uni.createFrom().voidItem());
        when(outbox.markPublished(event.eventId(), WORKER, NOW))
                .thenReturn(Uni.createFrom().voidItem());

        int dispatched = relay(outbox, publisher).dispatch(WORKER, NOW, Duration.ofSeconds(30), 10)
                .await().indefinitely();

        assertEquals(1, dispatched);
        verify(outbox).markPublished(event.eventId(), WORKER, NOW);
        verify(outbox, never()).reschedule(any(), anyString(), any(), anyString(), anyBoolean());
    }

    @Test
    void schedulesRetryWithBoundedSafeErrorWhenPublishFails() {
        var outbox = mock(VaultAuditOutboxPort.class);
        var publisher = mock(VaultAuditPublisherPort.class);
        var event = event(1);
        when(outbox.claimDue(WORKER, NOW, NOW.plusSeconds(30), 10))
                .thenReturn(Uni.createFrom().item(List.of(event)));
        when(publisher.publish(event)).thenReturn(Uni.createFrom().failure(
                new IllegalStateException("provider leaked sensitive detail")));
        when(outbox.reschedule(event.eventId(), WORKER, NOW.plusSeconds(1),
                "IllegalStateException", false)).thenReturn(Uni.createFrom().voidItem());

        int dispatched = relay(outbox, publisher).dispatch(WORKER, NOW, Duration.ofSeconds(30), 10)
                .await().indefinitely();

        assertEquals(1, dispatched);
        verify(outbox).reschedule(event.eventId(), WORKER, NOW.plusSeconds(1),
                "IllegalStateException", false);
        verify(outbox, never()).markPublished(any(), anyString(), any());
    }

    @Test
    void deadLettersEventAtMaximumAttemptCount() {
        var outbox = mock(VaultAuditOutboxPort.class);
        var publisher = mock(VaultAuditPublisherPort.class);
        var event = event(12);
        Instant retryAt = NOW.plusSeconds(1024);
        when(outbox.claimDue(WORKER, NOW, NOW.plusSeconds(30), 10))
                .thenReturn(Uni.createFrom().item(List.of(event)));
        when(publisher.publish(event)).thenReturn(Uni.createFrom().failure(new RuntimeException("failure")));
        when(outbox.reschedule(event.eventId(), WORKER, retryAt, "RuntimeException", true))
                .thenReturn(Uni.createFrom().voidItem());

        int dispatched = relay(outbox, publisher).dispatch(WORKER, NOW, Duration.ofSeconds(30), 10)
                .await().indefinitely();

        assertEquals(1, dispatched);
        verify(outbox).reschedule(event.eventId(), WORKER, retryAt, "RuntimeException", true);
    }

    @Test
    void emptyClaimDoesNotPublishAnything() {
        var outbox = mock(VaultAuditOutboxPort.class);
        var publisher = mock(VaultAuditPublisherPort.class);
        when(outbox.claimDue(WORKER, NOW, NOW.plusSeconds(30), 10))
                .thenReturn(Uni.createFrom().item(List.of()));

        int dispatched = relay(outbox, publisher).dispatch(WORKER, NOW, Duration.ofSeconds(30), 10)
                .await().indefinitely();

        assertEquals(0, dispatched);
        verifyNoInteractions(publisher);
    }

    private static VaultAuditOutboxRelay relay(VaultAuditOutboxPort outbox, VaultAuditPublisherPort publisher) {
        return new VaultAuditOutboxRelay(outbox, publisher, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static VaultAuditOutboxEvent event(int attempts) {
        return new VaultAuditOutboxEvent(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(),
                UUID.randomUUID(), 1, "operator", "SECRET_ROTATED", "", NOW, attempts);
    }
}
