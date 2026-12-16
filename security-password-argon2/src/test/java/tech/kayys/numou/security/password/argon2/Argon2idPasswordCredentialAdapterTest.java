package tech.kayys.numou.security.password.argon2;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.domain.authentication.PasswordHash;

import static org.junit.jupiter.api.Assertions.*;

class Argon2idPasswordCredentialAdapterTest {

    @Test
    void hashesWithArgon2idPhcEncodingAndVerifiesCorrectPassword() {
        var adapter = new Argon2idPasswordCredentialAdapter(19 * 1024, 2, 1);
        PasswordHash hash = adapter.hash("synthetic-password".toCharArray());

        assertTrue(hash.encoded().startsWith("$argon2id$v=19$m=19456,t=2,p=1$"));
        assertTrue(adapter.verify("synthetic-password".toCharArray(), hash));
        assertFalse(adapter.verify("incorrect-password".toCharArray(), hash));
        assertFalse(adapter.needsRehash(hash));
    }

    @Test
    void generatesDifferentSaltForEachHash() {
        var adapter = new Argon2idPasswordCredentialAdapter(8 * 1024, 1, 1);

        PasswordHash first = adapter.hash("same-password".toCharArray());
        PasswordHash second = adapter.hash("same-password".toCharArray());

        assertNotEquals(first.encoded(), second.encoded());
        assertTrue(adapter.verify("same-password".toCharArray(), first));
        assertTrue(adapter.verify("same-password".toCharArray(), second));
    }

    @Test
    void rejectsMalformedAndResourceExhaustingEncodedParameters() {
        var adapter = new Argon2idPasswordCredentialAdapter(19 * 1024, 2, 1);
        PasswordHash malformed = new PasswordHash("$argon2id$v=19$m=999999999,t=2,p=1$AAAA$AAAA");

        assertFalse(adapter.verify("password".toCharArray(), malformed));
        assertTrue(adapter.needsRehash(malformed));
    }

    @Test
    void marksLowerPolicyHashesForUpgradeButNeverDowngradesStrongerHashes() {
        var weakerPolicy = new Argon2idPasswordCredentialAdapter(8 * 1024, 1, 1);
        var currentPolicy = new Argon2idPasswordCredentialAdapter(19 * 1024, 2, 1);
        var strongerPolicy = new Argon2idPasswordCredentialAdapter(32 * 1024, 3, 1);

        PasswordHash weakHash = weakerPolicy.hash("password".toCharArray());
        PasswordHash strongHash = strongerPolicy.hash("password".toCharArray());

        assertTrue(currentPolicy.needsRehash(weakHash));
        assertFalse(currentPolicy.needsRehash(strongHash));
    }

    @Test
    void rejectsUnsafePolicyConfiguration() {
        assertDoesNotThrow(() -> new Argon2idPasswordCredentialAdapter(8 * 1024, 1, 1));
        assertThrows(IllegalArgumentException.class,
                () -> new Argon2idPasswordCredentialAdapter(4 * 1024, 1, 1));
        assertThrows(IllegalArgumentException.class,
                () -> new Argon2idPasswordCredentialAdapter(65 * 1024, 1, 1));
        assertThrows(IllegalArgumentException.class,
                () -> new Argon2idPasswordCredentialAdapter(19 * 1024, 11, 1));
        assertThrows(IllegalArgumentException.class,
                () -> new Argon2idPasswordCredentialAdapter(19 * 1024, 2, 9));
    }
}
