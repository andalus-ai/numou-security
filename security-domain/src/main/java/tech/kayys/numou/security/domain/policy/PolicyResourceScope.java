package tech.kayys.numou.security.domain.policy;

/** Scope declared by a policy target. Collection scope still requires a scoped-query contract. */
public enum PolicyResourceScope {
    RESOURCE_TYPE,
    RESOURCE_INSTANCE
}
