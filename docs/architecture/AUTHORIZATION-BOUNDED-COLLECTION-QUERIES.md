# Bounded Collection Query Authorization

## Purpose

A collection read is not an instance authorization with an empty resource ID. It is a separate authorization operation that must produce a server-issued scope consumed by the resource owner's repository adapter.

A boolean ALLOW is insufficient: it does not constrain which rows a query may return.

## Contract

The S4.5 application service first obtains a Security-owned `PolicyQueryScope` containing both type-wide and instance-specific policy constraints, then obtains a capability-owned `ResourceQueryScope`. It returns an `AuthorizedResourceQuery` only when both scopes match the verified request and all of the following hold:

1. A verified HUMAN principal is a member of the verified tenant.
2. The resource type is registered in the trusted `ResourceTypeRegistryPort`; unknown types fail closed.
3. The owning capability's `ResourceQueryScopeProviderPort` successfully creates a scope for the exact principal, tenant, resource type and action.
4. The scope is not expired and its maximum page size covers the requested page size.
5. If `ResourceTypeDefinition.instanceScopeRequired` is true, the owner must return a `RESTRICTED` scope, never a tenant-wide scope.
6. The general policy evaluator allows the resource-type permission. Explicit DENY, NO_MATCH, resolver failure, repository failure or audit failure prevents scope issuance.

Tenant and principal are deliberately absent from the caller command. They are derived from the verified current-principal context. Scope lifetime is capped at five minutes and checked when the owner scope is returned.

## Opaque scope reference

`ResourceQueryScope.scopeId` is an opaque server-issued reference, not SQL, a client filter, or a query fragment. The resource-owning capability must:

- create the scope only after applying its own ownership, assignment, visibility and lifecycle rules; identify itself using the exact registered `ownerCapability`;
- bind it to tenant, principal, resource type, action, and expiry;
- resolve it only on trusted server-side repository paths;
- translate it into parameterized database predicates (including the tenant predicate);
- reject unknown, expired, cross-tenant, cross-principal, or mismatched-action scope references;
- apply pagination and enforce `maxPageSize` at the repository boundary;
- never fetch all tenant rows and filter in application memory.

A scope ID alone does not implement row-level filtering. The owner capability must persist or otherwise securely retain the scope definition and resolve it at query time. Do not accept a scope ID from an HTTP request.

## Resource type semantics

- Unknown resource type: deny.
- `instanceScopeRequired=false`: a tenant scope may be sufficient only when the capability provider explicitly returns it.
- `instanceScopeRequired=true`: require `RESTRICTED`; tenant-only scope is rejected.
- General policy evaluation is still required for the resource-type/action permission. Type-wide policy ALLOW does not replace the owner-generated row restriction.
- SERVICE and PLATFORM callers are not admitted to this HUMAN tenant query service; their query authorization must use their dedicated authorization paths.

## Transaction and consistency

Scope creation and query execution must be treated as one bounded authorization workflow. Scope references should be short-lived, principal-bound and single-purpose. If the underlying ownership/visibility data changes, the owner must either invalidate the scope or ensure the repository resolves the current authorization predicate rather than trusting a stale copied list.

For highly sensitive data, prefer resolving the scope and executing the query in one database transaction or using a versioned scope snapshot with explicit consistency semantics. A stale or missing scope fails closed.

## Non-goals

- Security does not generate SQL or know capability table/column names.
- Security does not own Finance ledger/project/organization ownership data.
- This contract does not claim that a capability repository has implemented the scope resolver.
- This does not authorize exports or background jobs automatically; those require action-specific scopes and audit semantics.


## Combined policy and owner predicate

The repository must enforce both scopes in the same database query. The policy portion is equivalent to:

`tenant_id = :verifiedTenant`
AND `( :typeWideAllow = true OR resource_id IN (:allowedResourceIds) )`
AND `resource_id NOT IN (:deniedResourceIds)`

The resource-owner scope is an additional mandatory predicate (for example ownership, assignment, visibility or lifecycle). It is not replaced by the policy expression. If the policy compiler has no type-wide ALLOW and no explicit instance ALLOW IDs, it must deny rather than issue an empty/unrestricted scope. The 10,000 explicit-ID ceiling is enforced by the SPI value object; larger policy sets must fail closed until a separate database-native policy-predicate contract is implemented rather than using an oversized IN list.

The returned `AuthorizedResourceQuery` carries both independently bound scopes. Repository adapters must reject mismatched tenant, principal, resource type, action or expiry and must apply the earlier of the two expiries.
