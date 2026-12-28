# General Authorization Policy Application Orchestration

**Milestone:** S4.3  
**Modules:** `security-spi`, `security-application`, `security-domain`

## Execution boundary

The caller supplies only a permission and resource target. Tenant and principal are never accepted from a request body; `PolicyEvaluationService` obtains both from `CurrentPrincipalContextPort.require()`.

This general tenant policy path accepts only a verified HUMAN principal who is a member of the verified tenant. SERVICE actors must use the dedicated `ServiceAuthorizationService` path. PLATFORM actors must use the separately trusted platform authorization path.

The service adds the exact principal subject itself. Additional roles/groups are supplied only by `PolicySubjectResolverPort`, which receives the verified context and must not trust caller-selected subject identifiers.

## Effective policy snapshot

`AuthorizationPolicyRepositoryPort.findEffective(tenant, instant)` must execute tenant-scoped reads and return a consistent snapshot. For each policy ID, select the highest non-DRAFT revision (PUBLISHED or REVOKED). Return it only if PUBLISHED and effective at the supplied instant. A newer REVOKED revision suppresses older published revisions; a DRAFT revision does not displace the currently published revision. Implementations must not return foreign-tenant policies or multiple non-draft revisions for one policy ID.

The evaluator independently rejects cross-tenant and ambiguous input. A persistence implementation must provide the consistent-read guarantee; this interface does not itself create a transaction.

## Decision evidence and failure behavior

Every completed evaluation, including DENY, is appended through `PolicyDecisionAuditPort` before the result is returned. The record contains structured identifiers, requested permission/resource, outcome, reason, matched rule IDs and the explicit evaluation instant. It contains no credentials or raw tokens.

Missing verified context, wrong actor kind, missing tenant membership, subject-resolution failure, repository failure, malformed policy results and audit failure propagate as failures. There is no fallback to legacy RBAC grants and no fail-open behavior. Audit append must be durable; the persistence/outbox implementation and atomic coupling with protected business operations are later transactional integration work.

## Scope

This service does not replace the existing `DefaultAuthorizationService` or service authorization flow yet. It is the new general policy path. Migration and cutover require characterization tests, a single authoritative policy writer and a separate compatibility plan.

## Next gates

- S4.4: integrate the new policy service with resource authorization without weakening resource ownership/query predicates.
- S5: implement tenant-isolated policy persistence, optimistic revision publication, and transactional audit/outbox.
- S6: migrate existing authorization data and establish one authoritative writable policy store.
