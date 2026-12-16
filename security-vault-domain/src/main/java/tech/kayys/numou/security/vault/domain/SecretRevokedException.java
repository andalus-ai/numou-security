package tech.kayys.numou.security.vault.domain;

/** Raised when an operation attempts to use a secret after irreversible revocation. */
public class SecretRevokedException extends RuntimeException {
    public SecretRevokedException() {
        super("Secret is revoked");
    }
}
