# Repository guidance

## Ownership boundaries
- Identity owns canonical users, principals, credentials, credential lifecycle and organization identity.
- Core (`andalus-ai/numu`) owns tenant lifecycle, verified tenant context contracts and shared platform foundations.
- Security owns authentication/authorization enforcement, security policy, security audit and Vault.
- Do not create a second user or credential store in this repository.
- Tenant membership is not an application role. Never infer business permissions from tenant membership.

## Authentication rules
- The Quarkus OIDC layer must validate token signatures, issuer, audience, expiry and not-before constraints before `RequestSecurityFilter` runs.
- Treat identity-bearing claims as untrusted input even after token signature validation: require a nonblank subject and reject malformed configured UUID and tenant-membership claims.
- Never convert malformed identity claims into absent claims or silently discard malformed tenant memberships.
- Never trust a tenant header as proof of membership. Resolve tenant context through `TenantGuard` and fail closed.
- Do not log bearer tokens, passwords, session identifiers or raw identity claims.
- Keep proxy-derived client addresses disabled unless the deployment has a trusted-proxy boundary and explicit configuration.

## Implementation
- Keep domain/application modules framework-independent; put Quarkus/CDI/HTTP integration in adapter modules.
- Add focused unit tests for security decisions and malformed-input paths.
- Preserve stable public contracts; document compatibility changes.
- Run the repository verification workflow and Maven reactor verification when dependencies are available.
