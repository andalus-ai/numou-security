# Ledger Resource Authorization Integration Audit

## Status

Cross-capability design audit. No runtime code or public contract is changed in this milestone.

## Decision

Finance journal reads must use Numou Security's application-authorization capability. They must not use the physical `numou-access-control` capability, which owns facility/device/door access and expressly distinguishes physical actuation from application authorization.

The ledger is a Finance-owned resource. Security owns the decision about whether an authenticated principal may perform an action against that resource. Finance remains authoritative for ledger existence, tenant ownership, lifecycle and accounting data.

## Existing Security contracts inspected

The current Security repository already has reusable primitives:

- `security-domain` provides `Principal`, `AccessRequest`, `AccessDecision`, `PermissionEvaluator` and `ActionType`.
- `AccessRequest` carries the authenticated principal, Foundation `TenantId`, action, resource type, resource ID and a string context.
- `ActionType.READ` is available for read authorization.
- `security-spi` exposes `AuthorizationServicePort.authorize(AccessRequest)` and `ResourceAuthorizationPort.evaluate(AccessRequest)`.
- `DefaultAuthorizationService` performs tenant membership and RBAC permission checks, then invokes the optional resource authorization port when one is configured.
- `SecurityContext` contains the verified principal, tenant, roles and correlation ID. `RequestSecurityFilter` creates it only after token validation and tenant resolution.

This is sufficient vocabulary for a generic resource authorization request, but not yet a safe Finance integration contract by itself.

## Gaps that must be addressed

### 1. No stable SPI for obtaining the current verified principal context

The REST filter writes a verified context into adapter-local `CurrentSecurity`. The application package has a `SecurityContextProvider` interface, but the inspected active adapter does not expose a generic provider implementation through the Security SPI.

Finance currently bridges only Foundation's `RequestContextHolder`, which carries verified tenant and actor strings but not the typed Security `Principal`. Finance must not reconstruct a Principal from actor text or JWT/header values.

**Required:** expose a stable, framework-neutral current-principal context port from Security SPI, implemented by the Security adapter using the already verified request context. It should return the typed principal, verified tenant, and correlation metadata. It must not expose raw tokens or allow callers to set the context.

### 2. Current RBAC permission is resource-type-wide

`DefaultAuthorizationService` loads a set of `Permission` values and evaluates resource type + action. The default evaluator used by this service is constructed without scoped resource IDs. Therefore a grant such as `accounting-ledger.read` alone is not proof of access to one particular ledger.

The optional `ResourceAuthorizationPort` receives the full request including `resourceId`, but it is optional. When no resource port is configured, the service returns the RBAC allow decision. That fallback is unsafe if Finance relies on per-ledger restrictions.

**Required:** define an explicit, fail-closed resource-scope authorization path for resource types that require instance-level isolation. For Finance, the target resource type is `accounting-ledger`; the selected ledger ID is the resource ID. A deployment must not silently downgrade this resource type to type-wide RBAC when the required resource policy evaluator is absent.

### 3. Ledger selection is not authorization

A request may select a ledger identifier, but the selector is only a requested resource. Finance must validate that the ledger exists and belongs to the verified tenant, then Security must authorize the principal for that tenant/resource/action. Do not trust a query/header value as a permission grant.

### 4. Identity and physical Access Control are not alternative owners

- Identity owns canonical Person/Organization identity and subject profiles; it is not the owner of application authorization policy.
- Security owns authentication and application authorization enforcement.
- `numou-access-control` owns physical access-control decisions and actuation. It must not become the source of finance application permissions.
- Finance owns ledger definitions and accounting data; it must not own a parallel RBAC/ABAC engine.

The Identity repository currently contains authorization-related application classes despite its AGENTS ownership statement assigning authorization to Security. This is a separate ownership-alignment item to audit; do not add ledger authorization there or deepen Finance's dependency on Identity.

## Target Finance request flow

1. OIDC/security middleware validates the principal and tenant membership.
2. Security exposes the verified typed principal context through its stable SPI.
3. Finance resolves the requested ledger inside the verified tenant. Unknown or cross-tenant ledgers are not disclosed.
4. Finance creates a Security `AccessRequest` with:
   - tenant = verified tenant,
   - principal = verified Security principal,
   - action = `READ`,
   - resource type = `accounting-ledger`,
   - resource ID = selected ledger ID.
5. Security evaluates tenant membership, the `accounting-ledger.read` permission and mandatory instance-level ledger scope policy. Missing required policy infrastructure denies.
6. Only after authorization does Finance call `JournalEntryRepository.findAll(tenant, ledger)` or `findById(tenant, ledger, journalId)`.
7. Out-of-scope and nonexistent journal IDs return the same not-found response. Authorization failures are mapped to 403 without exposing policy internals.

## Contract and implementation sequence

1. **Security S1:** add a typed verified-current-principal SPI and adapter implementation; unit-test absence and request isolation.
2. **Security S2:** define mandatory resource-scope evaluation semantics for resource types that require instance-level authorization; retain existing generic RBAC behavior for resource types that do not require it.
3. **Security S3:** register `accounting-ledger` as a resource type requiring scope-aware authorization, with tests proving absent policy infrastructure denies.
4. **Finance F1:** add a Finance adapter bridge that consumes the Security SPI; resolve tenant/ledger from verified context and Finance ledger repository; do not add a direct dependency on Security adapter internals.
5. **Finance F2:** migrate journal list/detail endpoints to scoped repository overloads and add REST-level tenant/ledger isolation tests.

Do not combine all repositories into a single Maven reactor. Keep the public Security SPI additive and versioned; publish it before Finance consumes it.

## Acceptance criteria

- No principal is reconstructed from `RequestContextHolder.actor()`, a username, or an untrusted request field.
- No client-provided tenant ID can override the verified tenant.
- A ledger selector is checked against Finance's tenant-scoped ledger source before authorization.
- Type-wide RBAC alone cannot authorize a ledger when instance-level scope is mandatory.
- Missing resource-scope policy infrastructure fails closed for `accounting-ledger`.
- A principal authorized for ledger A cannot read ledger B in the same tenant.
- A principal from tenant A cannot read a ledger belonging to tenant B.
- Finance invokes only tenant/ledger-scoped journal repository methods.
- Security decisions are auditable without logging tokens or sensitive identity claims.
- The physical Access Control capability is not introduced as a Finance dependency.

## Verification

This is a documentation-only audit. No Maven tests were run and no runtime behavior changed. The implementation sequence requires focused Security unit/adapter tests and Finance REST + PostgreSQL scope tests, followed by both repositories' CI verification.
