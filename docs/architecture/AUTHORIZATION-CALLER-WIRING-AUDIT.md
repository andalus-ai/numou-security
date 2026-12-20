# M1.3d.1 — Authorization Caller and Wiring Audit

**Repository:** `andalus-ai/numou-security`  
**Baseline:** `main` at `a1a51bcb5baab1e208cbcf2c9c86c67c79d4af66`  
**Scope:** authorization APIs, CDI wiring, tenant selection, caller paths and tests  
**Runtime changes:** None; this is a source-grounded audit and implementation gate.

## Executive decision

Do not consolidate or delete either authorization path in this change. The deeper audit changes the initial assumption: these paths are not currently two equivalent, fully wired implementations. The `authz.AuthorizationService` path is explicitly produced by the Quarkus adapter and used by the social-graph integration pattern, while `DefaultAuthorizationService` is the candidate SPI implementation but its required `PolicyPort` has no production implementation or producer visible in this repository's active Maven reactor.

The safe next action is to make the candidate SPI path operationally complete and define a migration plan, not to rename one API or remove the other. Preserve the current request-facing path until parity tests cover its role mapping, tenant checks and audit behavior.

## 1. Actual wiring and callers

### 1.1 Active CDI production path

`security-adapter/.../SecurityProducer.java` produces:

- `RolePermissionMatrix` from restaurant and Social Graph defaults;
- a `GrantResolver` using `RoleGrantResolver` wrapped in a 30-second `CachingGrantResolver`;
- `security.application.authz.AuthorizationService`, constructed from that resolver and `AuditPort`.

This makes the `authz.AuthorizationService` path the explicitly wired application service in the Quarkus adapter. Its grants are derived from verified token group/role strings and a static `RolePermissionMatrix`; the in-repository producer does not wire a database/IAM-backed grant resolver.

### 1.2 Candidate SPI path

`DefaultAuthorizationService` implements both `security.application.authorization.AuthorizationService` and SPI `AuthorizationServicePort`. It loads permissions from `PolicyPort` and optionally calls `ResourceAuthorizationPort`.

However:

- no production `PolicyPort` implementation or CDI producer appears in the current repository tree/reactor;
- no `ResourceAuthorizationPort` implementation appears in the current repository tree/reactor;
- its only direct test constructs it with an in-memory lambda;
- the security adapter does not produce or explicitly qualify a `PolicyPort` implementation.

This means the SPI contract exists and has a unit-tested implementation, but production availability and CDI resolvability are not established by this repository. Do not claim that this is already the active authorization path.

### 1.3 Caller inventory

The request bridge `CurrentRequestSecurityContextProvider` converts `CurrentSecurity` into the domain `SecurityContext` and derives permissions from token roles via `RolePermissionMatrix`. `SecurityContextSocialGraphAuthorizationAdapter` then checks tenant equality, membership and a permission directly; it does not call either authorization service API.

The `authz.AuthorizationService` is produced by CDI, but this audit did not find a concrete in-repository business caller invoking its `require` or `decide` methods. Its production is not evidence of broad adoption. The Social Graph adapter is a separate direct permission-check path and is not a caller of that service.

The SPI `AuthorizationServicePort` has a single in-repository implementation: `DefaultAuthorizationService`. No cross-capability consumer was established from the inspected source tree. The Social Graph adapter is intentionally outside the active root reactor, as recorded in the root POM.

## 2. Authorization semantics and correctness gaps

### 2.1 Resource-level authorization is optional

When RBAC permits, `DefaultAuthorizationService` calls `ResourceAuthorizationPort` only when CDI resolves one. If no evaluator exists, it returns the RBAC allow. This is acceptable only for resource types whose declared policy is RBAC-only. Company, ledger and other ownership-sensitive resources must not silently inherit that behavior.

Required ABAC must be explicit by resource/policy class and must fail closed if its evaluator is unavailable. A global optional `Instance` is not a sufficient contract for sensitive resource types.

### 2.2 The two permission models are not yet equivalent

The candidate SPI uses `PolicyPort.permissionsFor(principal, tenantId)` and the domain `PermissionEvaluator`. The current producer uses token groups mapped through `RolePermissionMatrix` and `GrantResolver`.

Before migration, prove parity for action/resource naming, role grants, tenant scoping, ownership/resource checks, service identities, policy cache invalidation and denial reasons. Do not assume that token groups are a durable grant source or that the two permission sets are interchangeable.

### 2.3 Audit guarantees differ

In `authz.AuthorizationService`:

- `decide` evaluates permissions but does not write an audit entry;
- `require` writes an audit entry for a denial, but recovers audit sink failures and still returns denial;
- allowed sensitive actions are recorded only when callers explicitly invoke `auditPerformed`.

In `DefaultAuthorizationService`, the inspected class returns an `AccessDecision` and has no audit orchestration.

The target contract must distinguish decision evaluation from enforcement and audit. Define whether security audit is best-effort or mandatory for each operation class, and whether successful sensitive operations are recorded transactionally/outbox-backed. Do not accidentally turn audit failure into an authorization allow, and do not silently change availability semantics during migration.

### 2.4 Domain context can synthesize authentication metadata

The domain `SecurityContext` constructor defaults a missing `AuthenticationInfo` to authenticated OIDC. The current request bridge explicitly supplies OIDC metadata, but the default constructor can create an apparently authenticated context without evidence of token verification.

Remove this unsafe convenience only after auditing all constructors/callers, or make authentication metadata mandatory in the trusted-context construction path. A domain context must not be treated as proof that the principal was authenticated merely because a default value says OIDC.

## 3. Tenant selection finding

`TenantGuard.resolve` accepts a token tenant claim when the principal's membership set is empty. `Principal.isPlatformPrincipal()` currently defines a platform principal as a principal with no tenant memberships.

This is a semantic shortcut: absence of membership claims is being used as the platform-identity discriminator. A valid signed token protects claim integrity, but the code does not independently require an explicit platform-principal classification or platform capability before accepting an arbitrary tenant claim.

Before Finance integration, require an explicit trusted platform/service-principal classification (or an equivalent issuer-controlled claim with strict validation and policy), and define which principals may select a tenant without membership. Keep the existing mismatch rejection between token tenant and tenant header. Tenant membership still does not imply company/ledger authorization.

## 4. Module-boundary findings

- `security-domain` is framework-free and owns the authorization value model.
- `security-spi` owns replaceable policy and authorization ports.
- `security-application` depends on domain, SPI and Foundation application; it contains both service paths.
- `security-adapter` owns Quarkus request identity, CDI production and cache-backed role grants.
- `social-graph-adapter` depends on Security adapter and Social Graph application/persistence, but is excluded from the root release reactor.

Keep Finance dependent on a stable Security application/SPI contract, never on `CurrentSecurity`, `RequestSecurityFilter`, or Social Graph adapter classes. The HTTP request context bridge cannot be the only execution identity source because background jobs and async workflows do not necessarily have an HTTP request.

## 5. Recommended consolidation sequence

1. **Make the SPI path resolvable:** provide an explicit policy adapter/producer or deliberately define an external host-supplied extension point with startup validation. Do not permit a missing policy backend to look like a working authorization service.
2. **Define policy requirements by resource class:** RBAC-only versus mandatory resource/ownership evaluation. Missing mandatory evaluator must deny/fail closed.
3. **Unify the decision/enforcement contract:** model a verified actor/tenant, action, resource type and resource identifier; make enforcement and audit behavior explicit. Do not put raw client claims in generic context strings.
4. **Migrate real callers one at a time:** Social Graph and future Finance should consume the public contract, not duplicate role checks. Preserve compatibility until tests demonstrate parity.
5. **Harden tenant selection:** explicit platform/service principal provenance; no empty-membership inference as the sole bypass criterion.
6. **Harden execution context:** establish trusted job/service identity and verify Mutiny/executor propagation and cleanup.
7. **Remove legacy types and services only after usage inventory, parity tests and release compatibility review.**

## 6. Required tests before implementation is considered complete

- CDI boot test proving the chosen authorization service and all required policy ports resolve; missing required policy provider must fail startup or deny.
- RBAC allow/deny and tenant mismatch tests for the public contract.
- Resource evaluator allow/deny/failure tests, including mandatory evaluator missing.
- Exact resource ID and resource-type mismatch tests.
- Grant cache tenant/principal/role partitioning and invalidation tests.
- Audit tests for denial, allowed sensitive operation, audit sink failure, and idempotent/outbox delivery if mandatory.
- TenantGuard tests proving ordinary principals with empty/missing membership claims cannot impersonate platform principals; explicit platform/service principal tenant selection tests.
- SecurityContext construction tests proving an unauthenticated/default context cannot be represented as authenticated without trusted evidence.
- Background-job and reactive context tests before Finance uses this contract.

## Verification status

- Inspected the complete current repository tree and the relevant source, POM, producer and test files.
- No production implementation was changed.
- No Maven build, CDI boot test, unit test, integration test or CI workflow was run in this audit.
- Findings are based on the current `main` source snapshot listed above; runtime wiring must still be confirmed in a consuming Quarkus application.
