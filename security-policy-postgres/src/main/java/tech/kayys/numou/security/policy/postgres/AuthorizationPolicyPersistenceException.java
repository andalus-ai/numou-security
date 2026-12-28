package tech.kayys.numou.security.policy.postgres;

public final class AuthorizationPolicyPersistenceException extends RuntimeException {
    public AuthorizationPolicyPersistenceException(String message, Throwable cause) {
        super(message, cause);
    }
}
