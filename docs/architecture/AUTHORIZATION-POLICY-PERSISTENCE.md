# Authorization policy persistence

## Ownership and model

General tenant authorization policies are persisted by the Security capability,
not by Vault and not by a consuming business capability. The
`security-policy-postgres` adapter implements the existing effective-policy
read port and the policy lifecycle store port. Business resource ownership and
collection predicates remain owned by the resource capability.

## Revision semantics

The relational key is `(tenant_id, policy_id, revision)`. Rules are normalized
into an immutable child table. The repository selects the highest non-DRAFT
revision for each policy identity, then returns it only when it is PUBLISHED
and its publication timestamp is not after the evaluation instant.

Consequences:

- A newer DRAFT revision does not displace the current PUBLISHED revision.
- A newer PUBLISHED revision becomes effective and suppresses older revisions.
- A newer REVOKED revision suppresses older PUBLISHED revisions; old grants do
  not reactivate after revocation.
- A latest PUBLISHED revision with a future publication timestamp does not
  cause an older revision to be used as a fallback.
- Rule validity intervals remain half-open and are evaluated by the pure
  policy evaluator at the caller's explicit evaluation instant.

## Lifecycle and concurrency

Only these transitions are valid:

- DRAFT → PUBLISHED
- PUBLISHED → REVOKED

The store uses `updated_at` as an optimistic concurrency token and verifies
that a transition does not alter immutable identity, name, creation time, or
rule content. A new draft revision must be exactly one greater than the current
highest non-DRAFT published revision. Conflicting writers fail closed.

## Transactional evidence

Policy create/revision/publish/revoke operations append an immutable lifecycle
event and matching outbox record in the same database transaction as the
aggregate mutation. Failure to append either record rolls back the policy
change. Decision audit remains a separate concern handled by the policy
evaluation audit port.

## Tenant isolation

Every operation requires a tenant ID from trusted Security application
context. SQL statements bind tenant IDs explicitly and the adapter sets
transaction-local `app.tenant_id` for PostgreSQL RLS. RLS is enabled and
forced on revisions, rules, lifecycle events, and outbox rows. No query
accepts tenant IDs from an HTTP request body.

## Database invariants

- Revision rows can only be inserted as DRAFT.
- Revision identity and rule content cannot be updated.
- Lifecycle transitions are constrained by a database trigger.
- Policy rules cannot be inserted after their revision leaves DRAFT.
- Lifecycle events are append-only and cannot be truncated.
- Outbox delivery metadata is mutable for dispatch, but immutable event
  evidence remains separate.
- All foreign keys include tenant and policy identity to prevent cross-tenant
  rule/event attachment.

## Scope and non-goals

This milestone provides persistence, lifecycle CAS, tenant isolation, and
transactional evidence. It does not add an HTTP administration API or decide
who may create/publish/revoke policies. Those operations must be invoked behind
the platform's verified HUMAN authorization path and action-specific
permissions. It also does not provide a general outbox dispatcher; the
platform dispatcher owns delivery and retry orchestration.
