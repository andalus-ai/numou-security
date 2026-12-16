package tech.kayys.numou.security.vault.application;

/** Backwards-compatible application-layer alias for the domain revocation failure. */
public final class SecretRevokedException
        extends tech.kayys.numou.security.vault.domain.SecretRevokedException {
    public SecretRevokedException() {
        super();
    }
}
