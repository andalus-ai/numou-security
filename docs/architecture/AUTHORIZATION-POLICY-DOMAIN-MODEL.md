# General Authorization Policy Domain Model

**Milestone:** S4.1  
**Status:** Initial domain foundation  
**Module:** `security-domain`

## Purpose

Provide a framework-independent, tenant-owned policy model shared by Numou capabilities. This model is general application authorization; it is not the Vault secret-access policy model.

## Domain vocabulary

- `AuthorizationPolicy`: tenant-owned aggregate and revision lifecycle.
- `PolicyRule`: immutable ALLOW or DENY rule.
- `PolicySubject`: stable reference to a principal, role or service.
- `PolicyResource`: resource type or exact resource-instance target.
- `PolicyEffect`: ALLOW or DENY.
- `PolicyStatus`: DRAFT, PUBLISHED or REVOKED.
- `PolicyRule.validFrom/validUntil`: start-inclusive, end-exclusive validity window.

Identity resolution is not performed by these value objects. The subject identifier is a stable reference resolved by a trusted application adapter.

## Invariants

1. A policy belongs to exactly one tenant.
2. A policy revision contains at least one rule and unique rule identifiers.
3. Published revisions are immutable. Editing a published policy creates a new draft revision.
4. Only drafts can be published; only published revisions can be revised or revoked.
5. A revoked revision is terminal.
6. A resource-instance target requires a nonblank resource identifier.
7. A resource-type target cannot carry a resource identifier.
8. Rule validity uses a start-inclusive and end-exclusive interval.
9. The domain model does not decide authorization by itself. The application evaluator must implement explicit DENY precedence and default DENY.
10. A type-wide rule is not permission to return an entire collection. Collection access requires a separate scoped-query contract and resource-type registration enforcement.

## Deliberate non-goals in S4.1

- No generic expression language or executable scripts.
- No implicit wildcard subject or resource matching.
- No policy persistence or repository implementation.
- No HTTP, Quarkus, CDI or database dependencies.
- No reuse of Vault policy identifiers, tables or evaluation semantics.
- No direct dependency on Identity or resource-owning capability persistence.

Typed attribute conditions will be introduced only with a constrained attribute vocabulary, explicit missing/unknown semantics and deterministic evaluation tests.

## Next gates

- S4.2: policy evaluation contract and deterministic evaluator (DENY overrides ALLOW; no match denies).
- S4.3: policy administration/application ports and revision concurrency contract.
- S5: persistence, transactional publication, audit and outbox.
- S6: Identity authorization data migration and single-writer cutover.
