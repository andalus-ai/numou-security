package tech.kayys.numou.security.domain.authentication;

import java.util.Objects;

/**
 * Opaque credential presented to the trusted workload-identity verifier.
 * The value is intentionally not interpreted by the domain model.
 */
public final class ServiceExecutionCredential {
    private final String value;

    public ServiceExecutionCredential(String value) {
        Objects.requireNonNull(value, "credential value is required");
        if (value.isBlank() || value.length() > 16_384
                || value.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("credential must contain 1..16384 printable characters");
        }
        this.value = value;
    }

    /** Returns the opaque value for the verifier adapter only. Never log or persist it. */
    public String valueForVerification() {
        return value;
    }

    @Override
    public String toString() {
        return "ServiceExecutionCredential[REDACTED]";
    }
}
