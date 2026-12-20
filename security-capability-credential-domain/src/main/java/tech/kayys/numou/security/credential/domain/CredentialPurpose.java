package tech.kayys.numou.security.credential.domain;

import java.util.Objects;

/** Namespaced capability-defined purpose; never infer permissions from a purpose name. */
public record CredentialPurpose(String value) {
    public CredentialPurpose {
        Objects.requireNonNull(value, "value is required");
        if (!value.matches("[a-z][a-z0-9-]{1,63}:[a-z][a-z0-9-]{1,63}"))
            throw new IllegalArgumentException("purpose must use namespace:purpose format");
    }
}
