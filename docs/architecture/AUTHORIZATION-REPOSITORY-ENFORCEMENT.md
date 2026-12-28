# Authorization: repository execution boundary

## Scope

S4.7 adds the application-to-repository execution boundary for bounded collection
queries. It does not add persistence for Finance, CRM, projects, or other
resource-owning capabilities. Those repositories live with their owning
capabilities and must implement the SPI contract below.

## Execution flow

1. Security issues an `AuthorizedResourceQuery` containing a compiled
   `PolicyQueryScope` and a resource-owner `ResourceQueryScope`.
2. The caller supplies only a bounded page size and an optional opaque
   continuation token. Tenant, principal, resource type, action, policy IDs,
   owner scope IDs, and SQL predicates are not caller inputs.
3. `AuthorizedResourceQueryExecutionService` re-reads the current verified
   principal, requires a HUMAN tenant member, binds both scopes to that context,
   checks expiry, and enforces the owner page-size ceiling.
4. The owning repository receives both scopes and must repeat scope binding
   and expiry validation at execution time. It resolves the owner scope using
   trusted server-side state and executes one parameterized query containing
   both policy and owner predicates, tenant isolation, and bounded pagination.
5. The application boundary rejects repository responses larger than the
   requested page.

## Mandatory repository predicate

For the policy scope, a query must enforce:

```sql
tenant_id = :verified_tenant
AND (
  :type_wide_allow = TRUE
  OR resource_id IN (:allowed_resource_ids)
)
AND resource_id NOT IN (:denied_resource_ids)
```

The owner scope adds the owning capability's own visibility predicate:
ownership, assignment, lifecycle, organizational boundary, or another
capability-defined restriction. Both must be applied in the same query.
The scope IDs are opaque references and must never be interpolated into SQL.

Use prepared/bound parameters for every value. Apply the tenant predicate
regardless of whether the policy is type-wide. Never fetch all tenant rows and
filter in application memory. Never treat an empty explicit allow set as
unrestricted unless `typeWideAllow` is true. A denied ID always remains
excluded.

## Pagination

`AuthorizedResourcePageRequest` bounds page size and carries an optional
opaque continuation token. The owner must bind the token to both scope IDs,
tenant, principal, resource type, action, filters, and sort order; reject
replay across contexts; and re-check scope expiry when resolving it. Prefer
keyset pagination with a stable unique tie-breaker over unbounded offsets.
The token is not a SQL fragment or a client-selected row predicate.

## Consistency and failure behavior

- Missing, expired, mismatched, unknown, or revoked scope: fail closed.
- Owner scope cannot be resolved: fail closed.
- Policy and owner predicates cannot be combined safely: fail closed.
- Query timeout, persistence failure, or audit failure: propagate failure; do
  not return partial/unfiltered data.
- If authorization state changes during execution, use a transaction or
  versioned scope semantics that ensure the repository query observes a
  consistent authorized snapshot.
- A repository must not trust the application preflight alone: scope expiry
  can occur between validation and query execution.

## Current integration status

This repository contains no generic business-resource collection adapter to
which Security can safely attach these predicates. The vault repository
currently exposes version-specific secret operations, not a collection query
API, and Vault has its own separate policy model. This milestone therefore
provides the enforceable SPI and application execution boundary without
conflating Vault policy with general authorization or adding Finance-owned
persistence to Security.

A resource-owning capability is not production-integrated until its own
repository implements this contract and supplies database integration tests
proving tenant isolation, policy ALLOW/DENY, owner-scope filtering, pagination,
and expiry under concurrent scope changes.
