package tech.kayys.numou.security.audit.postgres;

/** Signals a failed PostgreSQL audit persistence operation. */
public final class AuditPersistenceException extends RuntimeException {
    public AuditPersistenceException(String message, Throwable cause) {
        super(message, cause);
    }
}
