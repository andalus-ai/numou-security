# Authorization and Execution Context Contract Audit

**Milestone:** M1.3d  
**Status:** Source audit / decision record  
**Scope:** `andalus-ai/numou-security`, with integration implications for Numou Foundation and Finance  
**Runtime changes:** None

## Executive decision

Do not connect Finance's `AccountingScopeProvider` directly to either authorization implementation yet. The repository currently exposes overlapping authorization models and multiple security-context representations. First establish one public authorization contract for resource selection and verify that its context remains bound to the request across reactive execution.

The intended boundary is:

- Foundation carries neutral execution metadata and provides explicit execution-context propagation.
- Security supplies verified principal + tenant and an authorization decision for a typed resource/action.
- Identity remains the authority for principal and organization identity.
- Finance resolves and validates accounting company, ledger and fiscal period after Security has authorized the selected company and ledger.
- A tenant membership or a tenant-scoped context is not, by itself, permission to access every company or ledger in that tenant.

## Source observations

### 1. Two authorization service APIs coexist

The repository contains two distinct application-level service paths:

- `security.application.authorization.AuthorizationService` with `DefaultAuthorizationService`, implementing the SPI `AuthorizationServicePort`.
- `security.application.authz.AuthorizationService`, which accepts an application `SecurityContext`, action/resource parameters, loads grants and writes audit entries.

These are not interchangeable APIs. The first accepts an `AccessRequest` and evaluates tenant-scoped permissions through `PolicyPort`, with optional `ResourceAuthorizationPort`. The second owns a separate grant-loading/audit orchestration and uses `ActionType` plus string resource identifiers.

There are also two `SecurityContext` types in different packages:

- `security.application.context.SecurityContext`: verified request identity, UUID tenant, roles and request metadata.
- `security.domain.authorization.SecurityContext`: principal, tenant, authentication information and permissions.

The adapter `CurrentRequestSecurityContextProvider` bridges `CurrentSecurity` to the domain authorization context. The `authz.AuthorizationService` instead accepts the application context type. This is a genuine integration ambiguity, not merely naming duplication.

**Decision:** treat `AuthorizationServicePort` + `AccessRequest` as the candidate cross-capability contract because it is already in the SPI and models principal, tenant, action and resource. Do not declare it canonical until its adapters, callers, test coverage and fail-closed semantics are reconciled. The second service must either be migrated behind that contract or documented as an internal legacy orchestration; do not create a third API.

### 2. Resource authorization is optional today

`DefaultAuthorizationService` accepts an optional `ResourceAuthorizationPort`. If none is resolvable, RBAC permission is returned without resource-level policy evaluation.

That behavior may be valid for capabilities whose policy is entirely RBAC, but it is not sufficient evidence that company/ledger resource selection is authorized. Finance must not infer resource authorization merely because `authorize(AccessRequest)` returned an RBAC allow.

**Decision:** define explicit semantics for resource classes requiring ABAC/resource checks. A missing required policy evaluator must deny/fail closed; optionality must be explicit per deployment/policy class, not silently interpreted as authorization for all resource types.

### 3. Tenant context and membership are not company/ledger authorization

`RequestSecurityFilter` constructs a token-derived principal and resolves tenant selection through `TenantGuard`. `TenantMembershipResolver` and `TenantResolver` also exist as separate SPI ports. The current principal model contains tenant memberships; this does not model company or ledger grants.

The filter also contains a special case: a token tenant claim is accepted for a platform principal with an empty membership set. This may be intentional for platform-level identities, but must be constrained by explicit platform-principal policy and not become a general tenant membership bypass.

**Decision:** Security should authorize typed resources such as `accounting-company` and `accounting-ledger` within the verified tenant. Finance should then validate accounting ownership relationships. A client-supplied company or ledger ID is a selector only, never proof of authorization.

### 4. Request context is currently adapter/request oriented

`CurrentRequestSecurityContextProvider` reads `CurrentSecurity` and fails when no request context is present. That is suitable for HTTP request access, but background jobs and asynchronous workflows need a separately established, verified service execution context. They must not inherit an arbitrary previous request's ThreadLocal state or synthesize a human principal.

Foundation's generic `ExecutionContext` is a carrier, not an authorization grant. Any bridge must preserve trusted provenance and must not treat generic attributes as proof of company/ledger access.

**Decision:** HTTP and background-job execution must both establish an explicit trusted security context. Reactive propagation must be tested across Mutiny thread switches and executor boundaries. No accounting scope resolution should depend on a raw ThreadLocal lookup without a documented propagation guarantee.

### 5. Audit behavior needs a single policy

The `authz.AuthorizationService` writes denial audit entries, but recovers audit sink failures before returning access denied. `DefaultAuthorizationService` returns an `AccessDecision` and does not itself provide the same audit orchestration in the inspected class.

These are different operational guarantees. A consolidation must decide which events are mandatory, whether audit failure blocks sensitive operations, and how successful sensitive actions are recorded. Do not silently change audit durability while consolidating APIs.

## Target integration contract

The future Finance adapter should conceptually perform the following sequence:

1. Require a verified execution identity with a non-anonymous principal and verified tenant.
2. Resolve the selected company within that tenant.
3. Ask Security to authorize the principal's requested action on that company resource.
4. Resolve the selected ledger and verify it belongs to that tenant and company.
5. Ask Security to authorize the requested action on that ledger resource.
6. Resolve the fiscal period using Finance repositories and verify tenant + ledger ownership, status and date constraints.
7. Construct the immutable `AccountingScope` only after all checks succeed.
8. Fail closed for missing context, missing required policy evaluator, mismatched ownership, inaccessible resources or ambiguous background-job identity.

The public API should use stable resource/action identifiers or typed value objects, not pass arbitrary authorization claims in a generic map. Finance must not depend on Security adapter classes or HTTP request types.

## Required follow-up implementation

### M1.3d.1 — Contract consolidation

- Inventory all usages and tests of both authorization service paths.
- Choose one SPI/application contract and migrate callers.
- Preserve current policy and audit semantics explicitly.
- Remove duplicate context types only after callers are migrated.
- Add tests for deny-by-default, required-vs-optional resource policy, tenant mismatch, resource mismatch and audit failure behavior.

### M1.3d.2 — Reactive execution context

- Inspect Foundation's current Mutiny context propagation and all request/job entry points.
- Add tests across event-loop, worker-thread and asynchronous continuation boundaries.
- Ensure request context is cleared at completion and cannot leak between requests.
- Define explicit service-principal/job context creation and verification.

### M1.3e — Finance scope resolver

Only after the above gates pass, implement the Finance adapter that authorizes company and ledger selection and validates fiscal-period ownership. Do not migrate AR repository schemas or backfill legacy data before this resolver is trustworthy.

## Verification status

- Source files and repository tree inspected through GitHub.
- No source/runtime code changed in this milestone.
- No Maven build, unit tests, integration tests or CI workflow was run.
- This document records source observations and an integration decision; it does not claim runtime behavior has been verified.
