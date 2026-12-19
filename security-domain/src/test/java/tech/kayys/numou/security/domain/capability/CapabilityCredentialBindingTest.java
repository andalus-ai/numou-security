package tech.kayys.numou.security.domain.capability;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class CapabilityCredentialBindingTest {
    @Test
    void rejectsMalformedPurposeAndUnboundedResourceId() {
        assertThrows(IllegalArgumentException.class, () -> new CapabilityCredentialBinding(
                UUID.randomUUID(), "survey-grant", "SURVEY", "id", Instant.now().plusSeconds(60)));
        assertThrows(IllegalArgumentException.class, () -> new CapabilityCredentialBinding(
                UUID.randomUUID(), "SURVEY_GRANT", "SURVEY", "x".repeat(257), Instant.now().plusSeconds(60)));
    }

    @Test
    void issuedSecretIsDefensivelyCopiedAndNeverPrinted() {
        char[] input = "A".repeat(43).toCharArray();
        IssuedCapabilityCredential issued = new IssuedCapabilityCredential(
                CapabilityCredentialReference.generate(), input, Instant.now().plusSeconds(60));
        input[0] = 'Z';
        char[] returned = issued.secret();
        assertEquals('A', returned[0]);
        returned[0] = 'Z';
        assertEquals('A', issued.secret()[0]);
        assertFalse(issued.toString().contains("A".repeat(43)));
        assertTrue(issued.toString().contains("<redacted>"));
    }
}
