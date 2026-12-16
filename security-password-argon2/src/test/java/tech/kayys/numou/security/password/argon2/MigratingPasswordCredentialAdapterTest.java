package tech.kayys.numou.security.password.argon2;

import org.junit.jupiter.api.Test;
import org.mindrot.jbcrypt.BCrypt;
import tech.kayys.numou.security.domain.authentication.PasswordHash;
import tech.kayys.numou.security.password.bcrypt.BCryptPasswordCredentialAdapter;

import static org.junit.jupiter.api.Assertions.*;

class MigratingPasswordCredentialAdapterTest {

    @Test
    void writesArgon2idAndContinuesToVerifyLegacyBcrypt() {
        var argon2 = new Argon2idPasswordCredentialAdapter(8 * 1024, 1, 1);
        var bcrypt = new BCryptPasswordCredentialAdapter(12);
        var adapter = new MigratingPasswordCredentialAdapter(argon2, bcrypt);

        PasswordHash newHash = adapter.hash("new-password".toCharArray());
        PasswordHash legacyHash = new PasswordHash(
                BCrypt.hashpw("legacy-password", BCrypt.gensalt(12)));

        assertTrue(newHash.encoded().startsWith("$argon2id$"));
        assertTrue(adapter.verify("new-password".toCharArray(), newHash));
        assertTrue(adapter.verify("legacy-password".toCharArray(), legacyHash));
        assertTrue(adapter.needsRehash(legacyHash));
        assertFalse(adapter.needsRehash(newHash));
    }

    @Test
    void unsupportedHashFormatsNeverAuthenticate() {
        var adapter = new MigratingPasswordCredentialAdapter(
                new Argon2idPasswordCredentialAdapter(8 * 1024, 1, 1),
                new BCryptPasswordCredentialAdapter(12));

        assertFalse(adapter.verify("password".toCharArray(), new PasswordHash("unknown-format")));
    }
}
