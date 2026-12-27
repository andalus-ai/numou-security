# Principal-to-subject binding proof ownership and atomicity

## Ownership

- **Security** owns authentication principals, the principal-to-subject binding, and any binding challenge/proof lifecycle: issuance, delivery orchestration, verification, single-use consumption, rate limiting and security audit.
- **Identity** owns canonical Person/Organization subjects and their typed subject references, existence and lifecycle. It does not own authentication challenges, proof secrets or proof consumption.
- **Core/Tenancy** owns tenant lifecycle, membership and verified tenant context.

A binding is an association record scoped to a verified tenant context. It grants no role, tenant membership, organization representation, delegated authority or resource access.

## Bind flow

1. Read principal and tenant only from `CurrentPrincipalContextPort.require()`; never accept either from a request body.
2. Require a HUMAN principal with membership in the verified tenant. This is a precondition to self-service association, not an authorization grant.
3. Resolve the canonical subject through an Identity-owned, read-only contract. Identity confirms the canonical subject ID/type and active subject state; it does not receive or consume a Security proof.
4. Require a Security-issued, opaque, high-entropy, short-lived proof bound to the exact tenant, principal, subject ID, subject type and operation purpose. Security owns delivery orchestration and proof verification. Never persist or log raw proof material.
5. Consume the proof atomically in the same Security database transaction that creates the binding, append-only audit evidence and outbox event. A proof may authorize only one binding operation. Concurrent attempts must have exactly one winner.
6. Enforce binding uniqueness and retry behavior with a stable operation/idempotency reference. Replaying a completed request may return its original result; it must not create another binding or consume a different proof.
7. Missing context, service/platform principal, mismatched subject, tenant mismatch, expired/replayed proof, policy failure or unavailable verification infrastructure fails closed.

## Transaction and distributed-system boundary

Identity subject resolution and Security binding persistence are separate capability boundaries. Do not claim a distributed ACID transaction across them.

- Perform the read-only Identity subject resolution before the Security write transaction.
- The Security write transaction must include proof consumption, binding creation, audit insertion and outbox insertion.
- If proof consumption and binding creation cannot share one database transaction, the implementation must provide an explicit durable state machine with recovery/reconciliation; a sequence of independent writes is not acceptable.
- Outbox publication is at-least-once. Consumers deduplicate by event ID and enforce aggregate revision ordering.
- Subject deletion/merge races require an explicit lifecycle policy (for example, tombstone/merge events and binding suspension/reconciliation). Do not assume the Identity read creates a permanent lock on the subject.

## Organization subjects are not representative authority

A successful proof of control over an Organization-associated contact channel does not prove legal authority to represent that Organization. Organization binding must not enable signing, financial, administrative or other representative actions. Such actions require a separate governed representation relationship, evidence/approval, scope, validity and authorization policy. If that workflow is not implemented, organization binding must remain informational and must not be used for delegated actions.

## Tenant semantics

The tenant ID scopes the Security binding and is derived from verified Security context. It does not imply that the canonical Identity subject is tenant-owned, nor does it establish Core/Tenancy membership. Do not ask Identity to assert tenant membership unless a separately owned, versioned contract explicitly gives Identity that responsibility.

## Revoke flow

- Find by verified tenant and binding ID; only the owning principal may use this self-service revoke path.
- Revoke idempotently using optimistic version compare-and-set.
- Persistence must include tenant predicates on both lookup and update.
- Administrative linking/revocation is a separate privileged use case and must be authorized explicitly.

## Contract correction required before runtime implementation

The current `CanonicalSubjectBindingVerifierPort.verify(tenantId, subjectId, subjectType, oneTimeBindingProof)` combines two responsibilities: validating Security-owned proof material and resolving an Identity-owned canonical subject. The method name and ownership are ambiguous, and the current contract does not expose an operation/idempotency reference.

Before adding a proof implementation, split these responsibilities:

- A Security-internal proof-consumption contract verifies and atomically consumes a Security-issued proof using the exact tenant/principal/subject/type/purpose/operation tuple.
- An Identity-owned read contract resolves a canonical subject reference and lifecycle state without receiving proof material or becoming an authorization authority.
- The Security application service coordinates both and persists the binding through the existing tenant-scoped repository.

Do not simply rename the existing interface or change its signature without checking all implementations, tests, consumers and release compatibility. Add characterization tests and a migration/deprecation plan for the current SPI.

## Non-goals

- No UUID, username, email, phone, OIDC `sub` or profile-based inference.
- No mapping of Identity `UserId` or Core/Tenancy `UserRef`.
- No implied membership, representative authority, role or resource permission.
- No direct Security dependency on Identity implementation modules.
- No cross-capability distributed transaction claim.
