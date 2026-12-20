# Authorization Policy Ownership and Cutover Audit

**Status:** architecture audit and implementation gate  
**Scope:** `numou-security` and existing authorization implementation in `numou-identity`  
**Decision:** Security owns authorization policy semantics, evaluation and enforcement. Identity's existing RBAC/ABAC implementation is a legacy integration/migration source until an explicit cutover is completed. Do not create a parallel Security grant store before reconciling the existing data.

## Executive findings

- Security owns public authorization orchestration contracts: `AuthorizationServicePort`, `PolicyPort`, `ResourceAuthorizationPort` and `ResourceAuthorizationRequirementPort`.
- Security's generic role resolver currently uses a static role-to-permission matrix. It is not a persistent tenant/resource grant store.
- Security's Vault policy engine has immutable tenant-scoped revisions, explicit ALLOW/DENY, validity windows and decision audit. It is Vault-specific; do not reuse Vault IDs, operations or tables for general authorization.
- Identity's current `AGENTS.md` says Security owns authorization, while Identity owns canonical Person/Organization subjects and profiles. Yet Identity still contains role/permission aggregates, role assignment persistence, `authorization_policies`, an ABAC evaluator and resource authorization orchestration.
- Identity V1 schema includes legacy `identity_users`, tenant membership, tenant roles, role permissions, user-role assignments and authorization policies. Identity guidance already says this migration is legacy schema, not proof of current ownership.
- Identity's `IdentityPolicyAdapter` implements Security's `PolicyPort` by converting `PrincipalId` to legacy `UserId` using the same UUID value. Identity guidance explicitly forbids assuming Security principal IDs equal legacy user IDs or canonical subject IDs. This is not a safe production bridge without an authoritative typed binding.
- Identity's `ResourceAuthorizationService` performs RBAC then attribute/ABAC evaluation, but returns allow when no matching active policy exists after RBAC. That is not equivalent to Security's fail-closed requirement for ownership-sensitive or unknown resource types.

## Source inventory

### Security
- `security-domain`: `Principal`, `AccessRequest`, `AccessDecision`, `Permission`, `PermissionEvaluator`.
- `security-spi`: generic RBAC and resource authorization ports. The resource port is an evaluator contract, not a persistence model.
- `security-application`: `DefaultAuthorizationService`, `RoleGrantResolver`, `RolePermissionMatrix`. The static matrix is a default, not sufficient for tenant/company/ledger ownership.
- `security-vault-*`: immutable Vault policy implementation. Useful patterns only; keep Vault policy isolated.

### Identity
- Domain: `Role`, `Permission`, role permission events.
- Application: `AuthorizationService`, `ResourceAuthorizationService`, ABAC `PolicyEvaluator` and policy model.
- Persistence: `tenant_roles`, `identity_permissions`, `tenant_role_permissions`, `tenant_user_roles`, `authorization_policies`.
- Security bridge: `IdentityPolicyAdapter` and `PostgresEffectivePermissionRepository`; the current principal-to-user UUID conversion is not authoritative.
- Resource policy: `PostgresAuthorizationPolicyRepository`; current no-matching-policy behavior allows after RBAC and needs semantic migration review.

## Target ownership

1. **Identity** owns canonical Person/Organization subjects, profiles, contacts, addresses and external identity references. It must not own the long-term authorization engine, policy semantics, application permission evaluation or decision audit.
2. **Security** owns principals, verified execution identity, authorization contracts, role/permission grant semantics, resource policy evaluation, policy administration, revocation and authorization decision audit. It owns the long-term authorization policy persistence boundary and migration path.
3. **Core/Tenancy** owns tenant lifecycle, membership and verified tenant context. Membership is a context/prerequisite fact, never an implicit grant to every resource.
4. **Resource-owning capabilities** own resource identity, tenant ownership, lifecycle and domain attributes. They register resource types and resolve facts through public capability-owned adapters. Security must not query capability databases.

## Required general policy model

- Tenant-scoped subjects: principal, role and trusted workload identity.
- Canonical resource type, resource instance/scope and action/permission.
- Explicit ALLOW or DENY; explicit DENY overrides ALLOW; no applicable policy defaults to deny.
- Bounded validity, revocation, policy revision/version and optimistic concurrency.
- Actor/approver provenance for sensitive publication and immutable/tamper-evident administration and decision audit.
- Tenant-scoped reads and writes; policy-store, registry and resource-resolver failures fail closed.
- Collection authorization is a separate scoped-query contract or authorized resource-ID set. A boolean allow must never mean all records in a tenant. Do not fetch all records and filter in memory.

## Critical principal-binding gate

Do not activate Identity's current `PolicyPort` adapter as a production bridge until Security provides an authoritative typed principal-to-legacy-actor/subject resolution contract. A future adapter must reject missing, ambiguous, inactive or cross-tenant bindings; use verified tenant context; never accept actor IDs from request bodies; and avoid a Security-to-Identity dependency cycle. Legacy user-role tables may be a temporary read source, but must not silently define canonical identity or membership ownership.

## Safe cutover sequence

### C0 — Ownership and compatibility audit
- Record the overlap and target ownership.
- Preserve existing Identity data and APIs while migration is designed.
- Prohibit new Identity-owned authorization features and a parallel Security policy store until the migration plan is approved.

### C1 — Security public contracts
- Complete and release verified-principal context.
- Complete and release mandatory instance authorization and resource-type registration.
- Define typed principal-to-legacy-actor binding without UUID inference.
- Publish a compatible Security BOM before downstream dependencies are added.

### C2 — Security policy core
- Add generic Security-owned policy domain/application model, separate from Vault.
- Define deny-overrides, validity, revision and revocation.
- Define scoped collection authorization separately from single-resource decisions.
- Test tenant isolation, default deny, explicit deny, expiry, revocation and store failures.

### C3 — Persistence and compatibility
- Inventory production consumers and data in Identity RBAC/ABAC tables.
- Choose one explicit strategy: transfer schema/data ownership to Security, or retain a temporary read-only Identity adapter with a dated retirement gate. Never run two writable sources of truth.
- Preserve IDs and audit provenance; migrate transactionally with reconciliation counts and rollback.
- Ensure permission resolution uses verified binding, not UUID coincidence.

### C4 — Capability integrations
- Each capability registers resource types and supplies its own tenant-bound resolver.
- Security evaluates verified principal, tenant, resource reference and action.
- Finance registers `accounting-ledger` only after Security contracts and a real policy store are released.
- Finance resolves ledger ownership and applies tenant+ledger predicates in its own database.

### C5 — Retire legacy Identity authorization
- Remove Identity-owned authorization orchestration/evaluation and writable policy persistence only after consumers migrate.
- Keep compatibility APIs only for a bounded transition.
- Add architecture tests preventing authorization logic from returning to Identity.

## Finance ledger acceptance criteria

1. Verified principal and tenant come from Security's trusted execution context.
2. Caller selects a ledger explicitly; no implicit primary/default ledger.
3. Finance resolves that ledger within the verified tenant before authorization.
4. Security authorizes the concrete `accounting-ledger` resource and requested action.
5. Missing policy, unknown type, missing binding, cross-tenant mismatch and policy-store outage deny/fail closed.
6. Finance invokes repository methods scoped by both tenant and ledger only after authorization.
7. Search, export, report and pagination enforce authorized scope in the database; collection boolean is not access to every ledger.
8. Cross-tenant and cross-ledger tests prove no row is returned or inferred through errors.

## Non-goals

- No second Identity user/principal table.
- No canonical Person/Organization profile data in Security.
- No reuse of Vault policy tables/classes for general authorization.
- No inference from tenant membership, token role labels, actor strings or UUID equality.
- No Finance-specific grant engine and no direct Finance DB access from Security.

## Verification

Source audit and architecture/cutover decision only. No runtime code, migration or dependency change is included; Maven tests were not run. PR #54 (verified principal) and PR #55 (mandatory instance authorization) remain open prerequisites. PR #57 is merged into PR #55's branch, not independently into `main`.
