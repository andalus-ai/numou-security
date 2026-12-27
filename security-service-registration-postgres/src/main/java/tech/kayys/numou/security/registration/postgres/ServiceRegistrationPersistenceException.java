package tech.kayys.numou.security.registration.postgres;

public final class ServiceRegistrationPersistenceException extends RuntimeException {
    public ServiceRegistrationPersistenceException(String message, Throwable cause) {
        super(message, cause);
    }
}
