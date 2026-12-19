# Numou Security — Agent Guidance

## Ownership boundaries
- Identity owns canonical users, principals, profiles and organization identity.
- Security owns credential policy/lifecycle, password hashing and verification, authentication/authorization enforcement, security policy, security audit and Vault.
- Core (andalus-ai/numu) owns tenant lifecycle, verified tenant context contracts and shared platform foundations.
- Do not create a second user/principal identity store in this repository.
- Credential records must be migrated behind an explicitly owned Security persistence boundary; do not silently duplicate the Identity user table or perform a destructive credential migration.
- Tenant membership is not an application role. Never infer business permissions from tenant membership.

## Authentication rules
- The Quarkus OIDC layer must validate token signatures, issuer, audience, expiry and not-before constraints before RequestSecurityFilter runs.
- Treat identity-bearing claims as untrusted input even after token signature validation: require a nonblank subject and reject malformed configured UUID and tenant-membership claims.
- Never convert malformed identity claims into absent claims or silently discard malformed tenant memberships.
- Never trust a tenant header as proof of membership. Resolve tenant context through TenantGuard and fail closed.
- Do not log bearer tokens, passwords, session identifiers or raw identity claims.
- Keep proxy-derived client addresses disabled unless the deployment has a trusted-proxy boundary and explicit configuration.

## Authorization rules
- Authorization adapters may derive permissions only from verified server-side execution context or an authoritative policy store; never from fields supplied by an access request body.
- A request-scoped policy adapter must verify that the requested principal and tenant exactly match the current verified context before resolving grants.
- Missing verified request context, principal mismatch, tenant mismatch, unknown roles and unavailable policy infrastructure must fail closed.
- Role-to-permission matrices are defaults, not a substitute for tenant/company/ledger/resource ownership policy.
- Do not treat tenant membership as authorization to every resource in the tenant.
- A resource type is RBAC-only only when a trusted server-side requirement policy explicitly classifies it as such. Unknown resource types must require resource authorization.
- Company, ledger, fiscal-period and other ownership-sensitive resources must require resource authorization and deny when either the requirement policy or evaluator is unavailable.
- A failed requirement-policy lookup or resource evaluator must never be converted into an allow decision.
- Keep decision evaluation, enforcement and audit guarantees explicit. Do not turn audit-sink failure into an allow decision.

## Execution-context and reactive rules
- Treat Foundation ExecutionContext as neutral metadata, not proof of authentication or authorization.
- Use Security CurrentSecurity only after RequestSecurityFilter has validated identity and resolved tenant membership.
- Use request-scoped CDI context for reactive HTTP request state; do not use ThreadLocal as a substitute for Quarkus/Vert.x context propagation.
- Never copy authenticated request identity into Foundation CurrentExecutionContext to cross Mutiny thread switches.
- Never capture request-scoped identity in singleton state, detached subscriptions, arbitrary executor tasks, message payloads or scheduled jobs.
- Security's request-to-Foundation execution-context bridge must fail closed when verified request context is absent; do not return an empty/anonymous/system context.
- Background and service-to-service execution must use ServiceExecutionIdentityVerifierPort with an opaque credential and trusted server-selected tenant/audience. The verifier owns its clock and must validate issuer, signature/proof, audience, tenant binding, not-before, expiry, token revocation and bounded maximum lifetime.
- Never derive service identity or trusted tenant/audience from message headers, job payloads or arbitrary request fields.
- A verified service identity is not a resource authorization decision. Apply normal Security and domain ownership policies after verification.
- Do not map service identities into the current Principal model until service-principal semantics are explicit; an empty tenant-membership set currently has platform-principal meaning.
- Vault's VaultWorkloadIdentity is Vault-specific and must not be reused as the general workload identity contract.

## Credential safety
- Never persist or log raw passwords, encoded password hashes, bearer tokens, session identifiers or MFA secrets in application logs.
- Use Argon2id for new password hashes. Keep BCrypt only as a legacy verification bridge while existing credentials are migrated.
- Preserve legacy hash compatibility during migration; never assume all existing hashes use one algorithm or parameter set.
- Do not bulk-rehash without the user's password or force resets as a migration shortcut.
- Rehash only after successful verification and persist the replacement atomically at the authoritative credential store.
- Use PasswordCredentialStorePort.replaceHashIfVersion with the version read during verification; treat false as a concurrent update and never retry with a stale password hash.
- Credential persistence adapters must join the caller active UnitOfWork/session transaction; do not open a second transaction for user-plus-credential registration.
- Keep encoded KDF parameters bounded before verification; never trust cost parameters read from persisted hashes.
- Run memory-hard KDF work on a bounded worker pool, never a reactive event loop; cap concurrent derivations and apply rate limiting before password verification.
- Use constant-time digest comparison and per-hash cryptographically random salts.
- Callers own mutable password arrays and should clear them in a finally block. Use provider APIs that accept char[] where possible and document intermediate copies.
- Keep password adapters isolated from Quarkus and persistence. Do not put credential storage in the crypto adapter.
- Treat KDF infrastructure failures separately from password mismatches; fail closed without masking outages.

## Implementation
- Keep domain/application modules framework-independent; put Quarkus/CDI/HTTP integration in adapter modules.
- Keep persistence and crypto implementations in adapter modules behind stable ports.
- Do not introduce dependencies from Security into Identity.
- Add focused unit tests for security decisions, malformed input, legacy credentials, wrong passwords and rehash paths.
- Preserve stable public contracts; document compatibility changes.
- New credential adapters must be listed in the Security BOM and active Maven reactor only when they have independent tests and documented ownership.

## Verification
- Read module POMs and relevant contracts before editing.
- Run narrow tests then the Maven reactor when dependencies are available.
- Run the repository verification workflow and clean-room consumer verification when dependencies are available.
- Report only observed build/CI outcomes; never claim unrun checks passed.
