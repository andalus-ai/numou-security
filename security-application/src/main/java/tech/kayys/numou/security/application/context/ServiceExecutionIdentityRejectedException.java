package tech.kayys.numou.security.application.context;

/** Raised when a verified workload credential does not satisfy the execution boundary. */
public final class ServiceExecutionIdentityRejectedException extends SecurityException {

    public ServiceExecutionIdentityRejectedException() {
        super("Service execution identity is invalid for this tenant, audience, scope or time");
    }
}
