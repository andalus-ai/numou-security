# General Authorization Policy Evaluation

**Milestone:** S4.2  
**Module:** `security-domain`  
**Status:** Deterministic evaluator foundation

## Contract

`PolicyEvaluator` is a pure function over a trusted `PolicyEvaluationContext` and an already tenant-scoped set of effective policy revisions. It does not resolve identities, load policy data, read a clock, query resource ownership, persist decisions or deliver audit records.

The application boundary must construct the context from verified principal/tenant context and authoritative role/service resolution. Never derive policy subjects from request body fields or caller-selected role names.

## Matching

A rule matches only when all conditions match:

1. Its policy revision is published and active at the evaluation instant.
2. Its half-open validity interval contains the evaluation instant.
3. Its exact typed subject reference is in the trusted resolved subject set.
4. Its normalized resource/action permission equals the requested permission.
5. Its resource type equals the requested resource type.
6. A resource-instance target has the exact requested instance ID. A resource-type target matches that resource type only.

There are no implicit wildcard subjects, action prefixes, resource aliases or attribute-expression fallbacks.

## Decision algorithm

- Any matching explicit DENY wins over every matching ALLOW, including rules from other policies.
- If no DENY matches and one or more ALLOW rules match, ALLOW.
- If no rule matches, DENY.
- A foreign-tenant policy in the supplied set, duplicate policy IDs, or an invalid/null policy set fails closed.
- Draft and revoked policies do not contribute rules.
- Matched rule IDs are returned in stable sorted order for decision evidence.

## Revision selection and persistence boundary

The evaluator accepts one effective revision per policy ID. The repository/application layer must select the authoritative published revision under a consistent read and enforce tenant scoping. If multiple revisions for one policy ID are supplied, evaluation denies as ambiguous. Publication/revision concurrency and durable audit are later application/persistence milestones.

## Important non-goals

- No implicit permission from tenant membership.
- No collection query authorization. A type-level ALLOW does not authorize returning every row; resource-owning capabilities must still apply tenant and authorized-resource predicates.
- No service identity verification, role resolution, resource existence/ownership lookup, audit delivery, persistence or cache.
- No Vault policy reuse. Vault secret access remains a separate capability.
- No attribute-based expressions until the vocabulary, unknown-value semantics and bounded evaluator are separately specified.

## Required follow-up

S4.3 should add the application orchestration and repository contract for consistent effective-revision selection, trusted subject resolution, decision audit and failure behavior. S5 should add durable policy persistence, optimistic revision publication and transactional audit/outbox semantics.
