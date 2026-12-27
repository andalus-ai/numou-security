package tech.kayys.numou.security.domain.policy;

/** Effect declared by a policy rule. DENY takes precedence during evaluation. */
public enum PolicyEffect {
    ALLOW,
    DENY
}
