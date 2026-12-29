# Authorization: policy query compilation

## Ownership

Security compiles the effective, tenant-scoped policy snapshot into a bounded
`PolicyQueryScope`. The resource-owning capability independently supplies a
`ResourceQueryScope`; repositories must enforce both scopes in the same
parameterized database query. This compiler does not own resource persistence
or decide resource ownership, assignment, visibility, or lifecycle.

## Evaluation

For the verified HUMAN principal and exact resource type/action:

- Resolve subjects through `PolicySubjectResolverPort`; caller-provided subject IDs are never accepted.
- Load the tenant-scoped effective policy snapshot through `AuthorizationPolicyRepositoryPort`.
- Match exact subject, permission, resource type, and half-open rule validity.
- Any matching type-wide DENY denies the whole collection, including type-wide or instance ALLOW rules.
- A matching instance DENY excludes that resource even when an instance ALLOW also matches.
- Type-wide ALLOW grants the type except for explicit instance DENYs.
- Without type-wide ALLOW, only explicitly allowed instance IDs are queryable, minus denied IDs.
- No matching ALLOW is default DENY. Ambiguous IDs, foreign-tenant policy rows, invalid policy snapshots, and more than 10,000 explicit IDs fail closed.

## Scope validity and audit

The compiler emits an opaque, principal/tenant/action/resource-type-bound scope
with a maximum five-minute lifetime. Its expiry is shortened to the next relevant
policy activation/expiration boundary, so a future DENY cannot be bypassed by a
previously compiled scope. Both ALLOW and DENY compilation decisions are appended
to the policy audit port before a scope is emitted or a denial is returned. Audit
failure prevents scope emission.

## Repository enforcement

A collection repository must bind the verified tenant and apply the policy
predicate and owner-issued predicate together. For policy scope:

```sql
tenant_id = :verified_tenant
AND (
  :type_wide_allow = TRUE
  OR resource_id IN (:allowed_resource_ids)
)
AND resource_id NOT IN (:denied_resource_ids)
```

The owner scope is an additional mandatory predicate, not a replacement.
All values are bind parameters. Never interpolate a scope ID into SQL, fetch all
tenant rows and filter in application memory, or treat a type-level ALLOW as
authorization for unbounded collection access.

This compiler does not itself prove that a resource repository has enforced the
returned scope; production readiness requires the owner capability's query
adapter to consume both scopes in a bounded database query.
