package tech.kayys.numou.security.subjectbinding.postgres;

public final class SubjectBindingPersistenceException extends RuntimeException {
    public SubjectBindingPersistenceException(String message, Throwable cause) {
        super(message, cause);
    }
}
