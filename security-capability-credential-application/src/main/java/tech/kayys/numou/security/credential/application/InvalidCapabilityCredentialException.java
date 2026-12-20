package tech.kayys.numou.security.credential.application;

/** Uniform failure for unknown, expired, revoked, mismatched or invalid bearer credentials. */
public final class InvalidCapabilityCredentialException extends RuntimeException {
    public InvalidCapabilityCredentialException() { super("Invalid capability credential"); }
}
