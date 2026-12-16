package tech.kayys.numou.security.domain.authentication;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class PasswordHashTest {

    @Test
    void rejectsNullAndBlankEncodedValues() {
        assertThrows(NullPointerException.class, () -> new PasswordHash(null));
        assertThrows(IllegalArgumentException.class, () -> new PasswordHash(" "));
    }

    @Test
    void redactsEncodedValueFromToString() {
        var hash = new PasswordHash("$2a$12$synthetic-test-hash");
        assertEquals("PasswordHash[REDACTED]", hash.toString());
        assertFalse(hash.toString().contains("synthetic-test-hash"));
    }

    @Test
    void preservesOpaqueEncodedValueForAdapterUse() {
        var encoded = "$2a$12$synthetic-test-hash";
        assertEquals(encoded, new PasswordHash(encoded).encoded());
    }
}
