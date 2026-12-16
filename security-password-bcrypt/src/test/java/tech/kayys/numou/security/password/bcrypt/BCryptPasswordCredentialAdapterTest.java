package tech.kayys.numou.security.password.bcrypt;

import org.junit.jupiter.api.Test;
import org.mindrot.jbcrypt.BCrypt;
import tech.kayys.numou.security.domain.authentication.PasswordHash;

import static org.junit.jupiter.api.Assertions.*;

class BCryptPasswordCredentialAdapterTest {

    @Test
    void hashesAndVerifiesPasswords() {
        var adapter = new BCryptPasswordCredentialAdapter(12);
        char[] password = "synthetic-password".toCharArray();

        PasswordHash hash = adapter.hash(password);

        assertTrue(hash.encoded().startsWith("$2a$12$"));
        assertTrue(adapter.verify("synthetic-password".toCharArray(), hash));
        assertFalse(adapter.verify("incorrect-password".toCharArray(), hash));
        assertFalse(adapter.needsRehash(hash));
    }

    @Test
    void verifiesLegacyIdentityJbcryptHashesWithoutChangingTheirEncoding() {
        String legacyEncoded = BCrypt.hashpw("legacy-password", BCrypt.gensalt(12));
        PasswordHash legacyHash = new PasswordHash(legacyEncoded);
        var adapter = new BCryptPasswordCredentialAdapter(12);

        assertTrue(adapter.verify("legacy-password".toCharArray(), legacyHash));
        assertEquals(legacyEncoded, legacyHash.encoded());
        assertFalse(adapter.needsRehash(legacyHash));
    }

    @Test
    void requestsUpgradeOnlyWhenExistingWorkFactorIsLower() {
        PasswordHash lowerCost = new PasswordHash(BCrypt.hashpw("password", BCrypt.gensalt(10)));
        PasswordHash sameCost = new PasswordHash(BCrypt.hashpw("password", BCrypt.gensalt(12)));
        PasswordHash higherCost = new PasswordHash(BCrypt.hashpw("password", BCrypt.gensalt(13)));
        var adapter = new BCryptPasswordCredentialAdapter(12);

        assertTrue(adapter.needsRehash(lowerCost));
        assertFalse(adapter.needsRehash(sameCost));
        assertFalse(adapter.needsRehash(higherCost));
    }

    @Test
    void malformedOrUnsupportedHashesNeverAuthenticate() {
        var adapter = new BCryptPasswordCredentialAdapter(12);
        PasswordHash malformed = new PasswordHash("not-a-bcrypt-hash");

        assertFalse(adapter.verify("password".toCharArray(), malformed));
        assertTrue(adapter.needsRehash(malformed));
    }

    @Test
    void rejectsUnsupportedWorkFactors() {
        assertThrows(IllegalArgumentException.class, () -> new BCryptPasswordCredentialAdapter(3));
        assertThrows(IllegalArgumentException.class, () -> new BCryptPasswordCredentialAdapter(31));
    }

    @Test
    void requiresNonNullArguments() {
        var adapter = new BCryptPasswordCredentialAdapter(12);

        assertThrows(NullPointerException.class, () -> adapter.hash(null));
        assertThrows(NullPointerException.class,
                () -> adapter.verify(null, new PasswordHash("not-a-bcrypt-hash")));
        assertThrows(NullPointerException.class,
                () -> adapter.verify(new char[0], null));
        assertThrows(NullPointerException.class, () -> adapter.needsRehash(null));
    }
}
