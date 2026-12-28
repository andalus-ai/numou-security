# Numou Security — Agent Guidance

## Ownership boundaries
- Identity owns canonical Person and Organization subjects, profiles, contact points, addresses, and external identity references.
- Security owns authentication principals and their lifecycle, credential policy/lifecycle, password hashing and verification, authentication/authorization enforcement, verified request and service execution identities, security policy, security audit and Vault.
- A Security principal is not an Identity subject. Do not describe Identity as the owner of principals, credentials, authentication sessions or authorization state.
- Cross-capability principal-to-subject association requires an explicit, versioned contract and Security-owned binding lifecycle; never infer it from UUIDs, usernames, email addresses, phone numbers or OIDC `sub`.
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

## Verified request context
- Cross-capability consumers must use `CurrentPrincipalContextPort` from `security-spi` to obtain the current `VerifiedPrincipalContext`.
- The adapter implementation must read only the context established by `RequestSecurityFilter` after authentication and `TenantGuard` resolution.
- Never reconstruct a principal from an actor label, username, JWT claim, request header, or Foundation request-context string.
- Treat an absent context as unauthenticated/unavailable and fail closed for operations that require a principal; background work must establish its own explicit service-principal context.
- Tenant membership is identity context, not authorization. Consumers must still authorize requested resources and actions through Security authorization contracts.
- Do not expose bearer tokens, credentials, raw claims, or mutable request objects through the context SPI.

## Authorization and resource scope
- Tenant membership and type-level RBAC permission do not prove access to a particular resource instance.
- Every `AccessRequest` with a nonblank `resourceId` must pass the configured `ResourceAuthorizationPort` after RBAC permits; if no resource evaluator is configured, deny.
- Collection-level requests (blank `resourceId`) may use type-level RBAC, with optional ABAC evaluation when configured. Collection queries must independently constrain results to the verified tenant and authorized resource scope; an allow decision for a collection is not permission to return every tenant row.
- Resource adapters must verify resource existence and tenant ownership before evaluating instance grants, and must not reveal cross-tenant existence.
- Finance's `accounting-ledger` resource type must use instance-level policy for ledger-specific operations. Do not add ledger authorization to physical `numou-access-control`.
- Missing or unavailable resource policy must fail closed for instance requests. Never fall back to broad RBAC.

## Resource type registration and scope
- A capability owns its resource types and must declare them through a trusted `ResourceTypeDefinitionProvider` from `security-spi`; do not hard-code another capability's resource catalog in Security.
- Resource type identifiers are stable lower-case identifiers. Each declaration names exactly one owner capability and whether collection access requires instance/resource-scope evaluation.
- Security builds the registry from application-wired providers at startup. Duplicate declarations are configuration errors and must fail startup; provider ordering must never choose the winning policy.
- Providers are trusted deployment wiring only. Never accept resource-type registrations, ownership claims, or scope requirements from HTTP requests, tenants, roles, or user-controlled configuration.
- For a registered type with `instanceScopeRequired=true`, collection-level authorization must pass through `ResourceAuthorizationPort`; if the registry or evaluator is unavailable, deny protected operations.
- Every concrete resource instance continues to require `ResourceAuthorizationPort`, whether or not its type has been registered.
- An unregistered type is not implicitly marked protected by the registry; legacy collection-level RBAC compatibility remains. New capabilities must register protected resource types before exposing endpoints.
- The resource owner remains responsible for resolving resources under verified tenant scope and enforcing query predicates; Security evaluates authorization but does not own another capability's data.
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
- Keep SERVICE and PLATFORM as explicit principal kinds; an empty tenant-membership set never implies platform authority. Service identities use the separate service authorization path and never human tenant memberships.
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

## Capability credentials
- Capability credentials are not password credentials and are not Vault secrets. Use the dedicated capability-credential domain/SPI/application modules.
- Persist only a fixed-size keyed digest, key version, tenant/resource binding, purpose, issue/expiry/revocation metadata and opaque credential ID. Never persist or log the bearer secret.
- Bearer material must contain at least 256 bits of CSPRNG entropy and be returned only once. Store/return an opaque reference separately so durable outboxes never need the bearer token.
- Digest computation must be keyed (HMAC-SHA-256 or stronger) with managed, versioned keys. Bind the digest to credential ID, tenant, purpose, resource type and resource ID. Keep old key versions available for validation until all credentials using them expire or are revoked.
- Resolve must check exact tenant, purpose and resource binding, status and expiry before granting a capability. Use constant-time digest comparison and uniform invalid-credential errors.
- Revocation must be tenant-scoped, idempotent, and serialized with credential resolution so a completed revoke prevents subsequent successful resolves.
- Do not substitute password hashes, reversible Vault storage, JWTs, or tenant membership for opaque capability credentials.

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


## Opaque capability credentials
- Use `CapabilityCredentialPort` for non-recoverable, purpose- and resource-bound bearer capabilities; do not use password hashing or Vault reveal APIs for this purpose.
- Build `CapabilityCredentialBinding` only from trusted persisted tenant/resource state, never request-supplied tenant or resource claims.
- Generate at least 256 bits of CSPRNG entropy and persist only a versioned keyed HMAC digest. Never persist a raw bearer secret, plain digest or reversible ciphertext.
- Resolution must atomically enforce tenant, purpose, resource, active status and expiry. Revocation must be idempotent and race-safe with resolution.
- Return raw secrets only once; clear caller-owned mutable arrays and never log secrets, digests or credential-bearing URLs.
- Keep capability credentials distinct from user/service authentication principals and recoverable Vault secrets.
- See `docs/CAPABILITY-CREDENTIALS.md` for persistence, key rotation, abuse-control and integration requirements.


## Principal and service-actor boundaries
- Never infer platform authority from an empty tenant-membership set. Principal kind and authority must be explicit and established by a trusted issuer or server-side policy.
- Keep human tenant membership distinct from a verified service/workload tenant binding. Never insert service tenant bindings into human membership collections.
- Do not map workload scopes to human role/group strings or use a service handle, empty membership set, or token tenant claim as platform authority.
- A verified service identity is an authenticated actor assertion, not an authorization grant. Enforce audience, tenant, delegated scope, RBAC, resource-level policy and domain ownership independently.
- Keep human OIDC request identity mapping separate from scheduler, message-consumer and service-to-service identity mapping.
- Before changing Principal, audit Identity's canonical principal/service-account model, token issuance, persistence, all constructors and cross-capability consumers. Do not create a duplicate principal registry in Security.
- Preserve human authorization compatibility with characterization tests. Explicitly test that an empty-membership HUMAN cannot obtain platform behavior.
- See `docs/architecture/SERVICE-PRINCIPAL-SEMANTICS-AUDIT.md` before implementing principal-kind changes.


## Explicit principal kinds and tenant resolution
- Security Principal kind is explicit: HUMAN, SERVICE or PLATFORM. Empty tenant memberships always mean an unassigned HUMAN when using the legacy three-argument constructor; they never imply platform authority.
- Construct platform actors only with `Principal.platform` after a separately trusted platform identity boundary. Platform kind is not an authorization grant.
- Construct service actors only after successful `ServiceExecutionIdentityService` verification. Never treat a SERVICE tenant binding as human tenant membership.
- The interactive `RequestSecurityFilter` accepts only USER (HUMAN) tokens. SERVICE workloads and PLATFORM actors must use separate trusted execution boundaries; never promote a caller-controlled principal-kind claim.
- `TenantGuard` must require HUMAN membership for tenant claims/headers, reject SERVICE actors from the interactive path, and require an explicit PLATFORM actor plus verified tenant claim for platform tenant selection.
- Identity's USER/SERVICE projection is a separate contract. Do not coerce SERVICE principal IDs to legacy `UserId` for membership lookup.
- See `docs/architecture/PRINCIPAL-KIND-AND-TENANT-BOUNDARY.md` for migration and integration gates.


## Principal-to-subject binding lifecycle
- Security owns principals, binding lifecycle, and binding challenge/proof issuance, delivery orchestration, verification, single-use consumption and audit. Identity owns canonical Person/Organization subjects and subject lookup; it does not own authentication or verification challenges/proofs. Core/Tenancy owns tenant membership.
- A binding is association metadata only. It grants no tenant membership, organization representation, role, delegated authority or resource access.
- Create bindings only from `CurrentPrincipalContextPort.require()`; never accept principal or tenant IDs from request payloads.
- Self-service binding requires a verified HUMAN principal in the already verified tenant and a one-time Security-issued proof bound to the exact tenant, principal, subject ID, subject type and binding purpose. A proof demonstrates control of an approved verification channel; it does not establish legal representation of an Organization.
- Security must atomically consume the proof in the same local transaction that creates the binding, audit record and outbox event. Identity subject lookup is a separate read and must not consume Security proof material. Missing, mismatched, expired, replayed or unavailable proof verification fails closed.
- Never attach a subject merely because the caller knows its UUID. Do not infer bindings from UUID equality, usernames, email, phone, OIDC `sub`, or profile similarity.
- Persist only proof reference/verification evidence; never persist or log the raw one-time proof.
- Binding persistence must enforce tenant-scoped exact-tuple idempotency and optimistic versioned revocation. Audit/outbox records must be transactional with persistence.
- See `docs/architecture/PRINCIPAL-SUBJECT-BINDING-LIFECYCLE.md`.


## Service authorization
- Non-HTTP workloads must authenticate through `ServiceExecutionIdentityVerifierPort` using an opaque credential and trusted server-selected tenant/audience.
- Use `ServiceAuthorizationService` and `ServiceAuthorizationPolicyPort` for service actions; never translate workload scopes into human roles or pass SERVICE actors through human `AccessRequest` / `PolicyPort` authorization.
- The policy adapter owns scope-to-action/resource mapping, tenant/resource ownership, collection predicates, audit and fail-closed behavior. Caller-supplied required-scope strings are not authorization evidence.
- No production workload access is enabled until a concrete trusted verifier and policy adapter plus scheduler/message/service ingress integration tests exist.
- See `docs/architecture/SERVICE-AUTHORIZATION-BOUNDARY.md`.


## Service authorization policy ownership
- Security owns service-principal registration, service authorization policy and decision evidence; Identity's legacy `service_accounts` tables are migration evidence only and are not the authoritative runtime registry.
- Never reuse Identity's human `IdentityPolicyAdapter`, `authorization_policies`, tenant roles or service-account role join as service authorization. Service scopes are not human roles.
- Service authorization must resolve an enabled Security-owned registration by verified principal, exact tenant, issuer and audience; map delegated scopes to exact action/resource capabilities using server-owned policy; and delegate resource ownership/query predicates to the resource-owning capability.
- Preserve Finance's company/ledger/fiscal-period scope checks independently of service tenant binding or delegated scopes.
- Required service decision evidence must be structured and durable; never put raw credentials or credential digests in audit data. Do not overload free-form audit text for security-critical fields.
- See `docs/architecture/SERVICE-AUTHORIZATION-POLICY-OWNERSHIP-AUDIT.md` before implementing a service policy adapter.


## Service principal registration domain
- `ServicePrincipalRegistration` is Security-owned and binds a verified `PrincipalId` to one tenant, exact issuer, service name, allow-listed audiences, lifecycle and server-owned `ServiceCapabilityGrant` set.
- `ServiceCapabilityGrant` maps one exact delegated scope to one `ActionType` and resource type; no wildcard/prefix semantics. It does not grant a resource instance or bypass resource-owner checks.
- Resolve registrations only from verified principal and trusted tenant context. Expected audience must come from trusted server configuration, never caller payload/header.
- Registration lifecycle is ACTIVE/SUSPENDED/REVOKED; REVOKED is terminal. Persist transitions with optimistic version checks and database-enforced uniqueness on `(tenant_id, principal_id)`.
- Every registration repository operation must be tenant-scoped. A uniqueness conflict is not a successful create; load and compare the existing record.
- Domain and repository SPI do not constitute a production policy adapter or durable registry. See `docs/architecture/SERVICE-PRINCIPAL-REGISTRATION-DOMAIN.md`.


## Service registration persistence
- Persist workload registrations in the Security-owned `security-service-registration-postgres` adapter; do not reuse Identity's legacy service-account tables.
- Enforce unique `(tenant_id, principal_id)`, tenant predicates on every repository operation, and PostgreSQL RLS using the trusted transaction-local `app.tenant_id` setting.
- Registration parent, audiences, exact capability grants and metadata-only outbox event must commit in one transaction. Never persist credentials, bearer tokens or token digests in registration/outbox rows.
- Updates require `incoming.version = expectedVersion + 1`, match the stored version, and must never transition a REVOKED row. A failed optimistic update returns false without child-row or outbox changes.
- Keep audience and capability grants normalized and constrained by tenant/registration composite foreign keys. Do not encode authorization grants in opaque JSON blobs.
- See `docs/architecture/SERVICE-PRINCIPAL-REGISTRATION-POSTGRES.md` for adapter and integration-test guarantees.
## Capability credential consolidation gate
- Before extending capability credentials or implementing one-time subject-binding proofs, read `docs/M2.18-CAPABILITY-CREDENTIAL-IMPLEMENTATION-RECONCILIATION.md`.
- The repository currently contains two overlapping credential models; the older Security SPI has a PostgreSQL adapter while the dedicated credential application modules do not yet have a PostgreSQL adapter.
- Do not add a third credential implementation, duplicate V203 storage, or claim single-use semantics until the canonical contract, persistence adapter and same-transaction binding integration are implemented and tested.


## Managed capability-credential cryptography
- Use `security-capability-credential-crypto` for HMAC-SHA-256 digesting and CSPRNG bearer generation; keep crypto behind the capability-credential SPI.
- A deployment must provide exactly one trusted CDI `CredentialDigestKeyProvider`; never add a hard-coded, environment-only, static, or development fallback key.
- Key providers return fresh caller-owned byte arrays of at least 32 bytes. Retain prior key versions until every credential using them is expired or revoked; fail closed for unavailable versions.
- Digest input must bind format version, key version, credential ID, tenant, purpose, resource type, resource ID and bearer secret. Do not weaken this canonical binding.
- Never log or persist raw bearer tokens, HMAC keys or digests. See `docs/M2.20-MANAGED-CAPABILITY-CREDENTIAL-CRYPTO.md`.
