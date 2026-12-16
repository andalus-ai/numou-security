package tech.kayys.numou.security.domain.authentication;

import java.util.Objects;
import java.util.UUID;

/** Opaque reference to a credential subject owned by another capability. */
public record CredentialSubjectId(UUID value) {
    public CredentialSubjectId {
        Objects.requireNonNull(value, "credential subject id cannot be null");
    }

    public static CredentialSubjectId of(UUID value) {
        return new CredentialSubjectId(value);
    }
}
