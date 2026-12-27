package tech.kayys.numou.security.domain.policy;

import java.util.Objects;

/** Stable policy subject reference; identity resolution remains owned by its capability. */
public record PolicySubject(PolicySubjectType type, String identifier) {
    public PolicySubject {
        Objects.requireNonNull(type, "type cannot be null");
        identifier = required(identifier, "identifier");
    }

    public static PolicySubject principal(String principalId) {
        return new PolicySubject(PolicySubjectType.PRINCIPAL, principalId);
    }

    public static PolicySubject role(String roleId) {
        return new PolicySubject(PolicySubjectType.ROLE, roleId);
    }

    public static PolicySubject service(String serviceId) {
        return new PolicySubject(PolicySubjectType.SERVICE, serviceId);
    }

    private static String required(String value, String name) {
        Objects.requireNonNull(value, name + " cannot be null");
        String normalized = value.trim();
        if (normalized.isEmpty()) {
            throw new IllegalArgumentException(name + " cannot be blank");
        }
        return normalized;
    }
}
