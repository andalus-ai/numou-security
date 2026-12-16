package tech.kayys.numou.security.credential.postgres;

public final class PasswordCredentialPersistenceException extends RuntimeException {
    public PasswordCredentialPersistenceException(String message, Throwable cause) {
        super(message, cause);
    }
}
