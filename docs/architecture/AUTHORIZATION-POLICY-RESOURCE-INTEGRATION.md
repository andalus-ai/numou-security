# General Policy and Resource Authorization Integration

## Decision

The general tenant policy evaluator is integrated as a second, mandatory authorization stage behind the resource-owning capability's existing resource evaluator.

For a concrete resource instance, the decision is:

1. The existing `DefaultAuthorizationService` checks tenant-scoped RBAC.
2. The `ResourceAuthorizationPort` decorator verifies that the supplied principal and tenant exactly match Security's current verified HUMAN context.
3. The resource owner's existing evaluator runs first. It remains authoritative for resource existence, tenant ownership, lifecycle and domain attributes.
4. Only after the owner evaluator allows does the decorator invoke the general tenant policy evaluator.
5. Both stages must allow. Owner denial stops evaluation; general policy DENY or NO_MATCH denies. Resolver, repository and audit failures propagate and cannot fall back to RBAC.

The decorator does not replace `ResourceAuthorizationPort`; it composes an existing owner evaluator with Security's general policy engine. The owner evaluator must be supplied explicitly. Do not configure the decorator around a permissive no-op evaluator.

## Concrete instance contract

- A concrete resource ID is required.
- Request principal and tenant must exactly equal the verified current principal context.
- Only verified HUMAN tenant members use this general tenant policy path.
- The action maps to the canonical `Permission(resourceType, action)`.
- The policy target is always `RESOURCE_INSTANCE`; a type-level ALLOW cannot be substituted for an instance-specific decision.
- Existing SERVICE and PLATFORM authorization flows remain separate and must not be routed through this human tenant adapter.
- Policy decision audit is awaited by `PolicyEvaluationService` before the composite evaluator returns.

## Collection access is deliberately not implemented here

A boolean `AccessDecision` cannot represent a database predicate, authorized ID set, or row-level scope. Therefore this decorator denies requests with no concrete resource ID before invoking either evaluator.

Collection access requires a separate bounded-query contract owned by the resource capability and enforced in the database (for example tenant + authorized ledger predicates). A type-level policy ALLOW or a collection boolean must never authorize fetching every row and filtering in memory. This milestone does not claim to solve collection query authorization.

## Composition requirement

The consuming application must wire the decorator as the `ResourceAuthorizationPort` used by `DefaultAuthorizationService`, with:
- the capability's existing ownership/resource evaluator as the delegate;
- the general `PolicyEvaluationService`;
- the same trusted `CurrentPrincipalContextPort` implementation used by Security.

Do not create two independent writable authorization stores. The general policy repository is Security-owned; the resource evaluator is a resource-capability-owned adapter.

## Failure semantics

- Missing verified context or request/context mismatch: fail closed.
- Owner evaluator denial: return denial without evaluating general policy.
- Owner evaluator failure or null: propagate/fail closed.
- General policy DENY or NO_MATCH: deny.
- Policy subject resolution, policy repository, or audit failure: propagate; never fall back to RBAC.
- Missing owner evaluator: composition is invalid; constructor rejects null.

## Non-goals

- No collection query predicate implementation.
- No resource ownership lookup inside Security.
- No SERVICE/PLATFORM policy unification.
- No legacy RBAC fallback when general policy infrastructure fails.
- No Finance-specific schema or direct capability database dependency.
