# Numou Security — Agent Guidance

## Capability ownership
- Security owns credential policy and verification, authentication enforcement, MFA, sessions, authorization, security audit and Vault.
- Identity owns canonical identity subjects and profile data. Never create duplicate person/user identity records.
- Core/Tenancy owns tenant lifecycle, membership and verified tenant context contracts.
- Business modules own business resource semantics and consume Security policy contracts.
- Tenant membership is not an implicit application role.

## Credential safety
- Never persist or log raw passwords, encoded password hashes, bearer tokens, session identifiers or MFA secrets in application logs.
- Password hashes are opaque values. Use adaptive password hashing, safe verification and rehash-on-success for outdated parameters.
- Preserve legacy hash compatibility during migration; never assume all existing hashes use one algorithm or parameter set.
- Do not bulk-rehash without the user's password or force resets as a migration shortcut.
- Keep credential persistence behind Security-owned ports and ensure replacement is atomic and auditable.
- Call needsRehash only after successful verification; it is not an authentication decision.
- Callers own mutable password arrays and should clear them in a finally block. Document when a provider API creates immutable intermediate copies.
- Keep the BCrypt compatibility adapter isolated from Quarkus and persistence. Do not treat its legacy dependency as the final password-hashing policy.

## Architecture
- Keep domain and SPI contracts framework-independent.
- Keep crypto implementations and persistence in adapter modules.
- Do not introduce dependencies from Security into Identity.
- Keep tenant context verified and fail closed on malformed identity claims.
- Add tests for malformed, missing, legacy and upgrade-required credentials.
- New credential adapters must be listed in the Security BOM and active Maven reactor only when they have independent tests and documented ownership.

## Verification
- Read module POMs and relevant contracts before editing.
- Run narrow tests then the Maven reactor when dependencies are available.
- Report only observed build/CI outcomes; never claim unrun checks passed.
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
