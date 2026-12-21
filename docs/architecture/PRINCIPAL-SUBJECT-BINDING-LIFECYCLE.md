# Principal-to-subject binding lifecycle

## Ownership
Security owns the association between a verified authentication principal and an Identity-owned canonical subject. Identity remains authoritative for canonical Person/Organization subjects and for verifying a subject's existence and legitimate tenant association. Core/Tenancy membership remains independent.

A binding grants no role, tenant membership, organization representation, delegated authority or resource access.

## Bind flow
1. Read principal and tenant only from `CurrentPrincipalContextPort.require()`; never accept either from a request body.
2. Require a HUMAN principal with membership in the verified tenant. This is a precondition to self-service association, not an authorization grant.
3. Require a one-time Identity-issued binding proof, then ask the Identity-owned `CanonicalSubjectBindingVerifierPort` adapter to validate the proof, subject existence/type and legitimate tenant association. The proof must be tenant- and subject-bound, short-lived, single-use and never persisted or logged by Security.
4. Reject verifier responses whose tenant, subject ID or type differs from the requested values.
5. Persist through `createIfAbsent`, atomically unique on tenant/principal/subject type/subject ID.
6. Missing context, service/platform principal, tenant mismatch or verifier failure denies/fails closed.

## Revoke flow
- Find by verified tenant and binding ID; only the owning principal may use this self-service revoke path.
- Revoke idempotently using optimistic version compare-and-set.
- Persistence must include tenant predicates on both lookup and update.
- Administrative linking/revocation is a separate privileged use case and must be authorized explicitly.

## Contract compatibility
The stable subject type codes are `person` and `organization`, aligned with the proposed Identity `CanonicalSubjectReference` contract. This Security code does not depend on that PR's artifact while it remains unpublished. Once released, boundary adapters should map the contract explicitly. Do not add Security-domain dependencies on Identity domain.

## Non-goals
- No UUID, username, email, phone, OIDC `sub` or profile-based inference. A caller cannot attach an arbitrary Person/Organization merely by knowing its UUID; Identity must issue and consume a one-time proof.
- No mapping of Identity `UserId` or Core/Tenancy `UserRef`.
- No implied membership, representative authority, role or resource permission.
- No direct Security dependency on Identity implementation modules.
- No PostgreSQL adapter/migration is included. That follow-up must add tenant-scoped uniqueness, optimistic updates, transactional audit/outbox and race/integration tests.
